//! `AbstractJdbcSsfStoresTests` and `DataSourceSsfJdbcOperationsTests` of the Java library, on
//! SQLite always, and on PostgreSQL, MySQL and MariaDB when `EASYSSF_DATABASE_TESTS=true` and
//! `EASYSSF_POSTGRES_URL` / `EASYSSF_MYSQL_URL` / `EASYSSF_MARIADB_URL` name the databases
//! (features `postgres`, `mysql`; MariaDB runs on the driver of MySQL).

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use easyssf_core::SsfEventToken;
use easyssf_receiver::Clock;
use easyssf_receiver::poll::{SsfPendingAck, SsfPollAckStore};
use easyssf_receiver::revocation::{SsfTokenClaims, SsfTokenRevocationStore};
use easyssf_receiver::set::{SsfJtiClaim, SsfJtiDedupStore};
#[allow(unused_imports)]
use easyssf_receiver_sqlx::SsfSqlRow;
use easyssf_receiver_sqlx::{
    SqlSsfJtiDedupStore, SqlSsfPollAckStore, SqlSsfStoreCleanup, SqlSsfTokenRevocationStore, SqlxSsfSqlOperations,
    SsfExpiringStore, SsfSqlError, SsfSqlMigrationStep, SsfSqlMigrator, SsfSqlOperations, SsfSqlSchema, SsfSqlStores,
    SsfSqlValue,
};
use serde_json::json;

const PREFIX: &str = "EASYSSF_";

#[derive(Clone)]
struct TestClock(Arc<Mutex<SystemTime>>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(SystemTime::now())))
    }

    fn clock(&self) -> Clock {
        let time = self.0.clone();
        Arc::new(move || *time.lock().unwrap())
    }

    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }

    fn advance(&self, duration: Duration) {
        *self.0.lock().unwrap() += duration;
    }
}

/// Serialises the tests on PostgreSQL, MySQL and MariaDB: cargo runs the tests in parallel, and these
/// databases are shared by all of them, each dropping and creating the same tables. SQLite is in
/// memory and private to the test, so the default run stays parallel.
static SHARED_DATABASES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The databases of one test, holding the lock on the shared ones until the test is done with them.
struct Databases {
    databases: std::vec::IntoIter<(&'static str, Arc<dyn SsfSqlOperations>)>,
    _shared: Option<tokio::sync::MutexGuard<'static, ()>>,
}

impl Iterator for Databases {
    type Item = (&'static str, Arc<dyn SsfSqlOperations>);

    fn next(&mut self) -> Option<Self::Item> {
        self.databases.next()
    }
}

/// Every database the tests run on: SQLite in memory always, the others when opted in.
async fn databases() -> Databases {
    let mut all: Vec<(&'static str, Arc<dyn SsfSqlOperations>)> = Vec::new();
    let mut shared = None;
    let sqlite = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    all.push(("sqlite", Arc::new(SqlxSsfSqlOperations::sqlite(sqlite))));
    if std::env::var("EASYSSF_DATABASE_TESTS").ok().as_deref() == Some("true") {
        shared = Some(SHARED_DATABASES.lock().await);
        #[cfg(feature = "postgres")]
        if let Ok(url) = std::env::var("EASYSSF_POSTGRES_URL") {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(4)
                .connect(&url)
                .await
                .unwrap();
            drop_tables(&SqlxSsfSqlOperations::postgres(pool.clone())).await;
            all.push(("postgres", Arc::new(SqlxSsfSqlOperations::postgres(pool))));
        }
        #[cfg(feature = "mysql")]
        if let Ok(url) = std::env::var("EASYSSF_MYSQL_URL") {
            let pool = sqlx::mysql::MySqlPoolOptions::new()
                .max_connections(4)
                .connect(&url)
                .await
                .unwrap();
            drop_tables(&SqlxSsfSqlOperations::mysql(pool.clone())).await;
            all.push(("mysql", Arc::new(SqlxSsfSqlOperations::mysql(pool))));
        }
        #[cfg(feature = "mysql")]
        if let Ok(url) = std::env::var("EASYSSF_MARIADB_URL") {
            let pool = sqlx::mysql::MySqlPoolOptions::new()
                .max_connections(4)
                .connect(&url)
                .await
                .unwrap();
            drop_tables(&SqlxSsfSqlOperations::mysql(pool.clone())).await;
            all.push(("mariadb", Arc::new(SqlxSsfSqlOperations::mysql(pool))));
        }
    }
    Databases {
        databases: all.into_iter(),
        _shared: shared,
    }
}

#[allow(dead_code)]
async fn drop_tables(db: &dyn SsfSqlOperations) {
    for table in [
        "EASYSSF_PROCESSED_SET",
        "EASYSSF_REVOCATION",
        "EASYSSF_POLL_ACK",
        "EASYSSF_SCHEMA_VERSION",
        "X_PROCESSED_SET",
        "X_REVOCATION",
        "X_POLL_ACK",
        "X_SCHEMA_VERSION",
        "MIGRATOR_TEST_VERSION",
        "MIGRATOR_TEST_ONE",
        "MIGRATOR_TEST_TWO",
    ] {
        let _ = db.execute(&format!("DROP TABLE {table}")).await;
    }
}

const TABLES: [&str; 3] = ["EASYSSF_PROCESSED_SET", "EASYSSF_REVOCATION", "EASYSSF_POLL_ACK"];

const ISSUER: &str = "https://t.example";

async fn create_tables(db: &dyn SsfSqlOperations) {
    for statement in SsfSqlSchema::statements(SsfSqlSchema::SCHEMA_SQL) {
        db.execute(&statement).await.unwrap();
    }
    // what MySQL and MariaDB need on top, schema-mysql.sql and schema-mariadb.sql
    for table in TABLES {
        migrate_identifiers(db, table).await;
    }
}

async fn migrate_identifiers(db: &dyn SsfSqlOperations, table: &str) {
    let product = db.database_product_name().await.unwrap();
    for statement in SsfSqlSchema::exact_identifier_statements(table, product.as_deref()) {
        db.execute(&statement).await.unwrap();
    }
}

async fn count(db: &dyn SsfSqlOperations, table: &str) -> i64 {
    let rows = db
        .query(&format!("SELECT COUNT(*) FROM {table}"), Some(1), &[])
        .await
        .unwrap();
    rows[0].i64(0).unwrap()
}

/// The types of a column that keeps 255 characters and takes two different texts for the same:
/// the first without regard to case, as the default collation of MySQL does, the others in what
/// else the database has to offer.
async fn types_that_compare_inexactly(name: &str, db: &dyn SsfSqlOperations) -> Vec<&'static str> {
    match name {
        // without regard to case; without regard to trailing spaces
        "sqlite" => vec!["VARCHAR(255) COLLATE NOCASE", "VARCHAR(255) COLLATE RTRIM"],
        "postgres" => {
            // PostgreSQL compares exactly unless a column is given a collation that does not
            db.execute(
                "CREATE COLLATION IF NOT EXISTS EASYSSF_IGNORES_CASE (provider = icu, locale = 'und-u-ks-level1', deterministic = false)",
            )
            .await
            .unwrap();
            // sensitive to case and accents, but takes the two ways to write a letter with an
            // accent for the same
            db.execute(
                "CREATE COLLATION IF NOT EXISTS EASYSSF_UNICODE (provider = icu, locale = 'und', deterministic = false)",
            )
            .await
            .unwrap();
            vec![
                "VARCHAR(255) COLLATE EASYSSF_IGNORES_CASE",
                "VARCHAR(255) COLLATE EASYSSF_UNICODE",
            ]
        }
        // the default collation of MySQL 8, named so that the test does not depend on the one of
        // the server; the binary one of MySQL 5.7, which ignores trailing spaces; one that is
        // sensitive to case and accents, but takes the two ways to write a letter with an accent
        // for the same; and the character sets of an old installation, which do not keep every
        // identifier: latin1 cannot be compared with one outside of it, ascii does not keep the
        // accent of the probe, utf8mb3 no character outside of the Basic Multilingual Plane
        "mysql" => vec![
            "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
            "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
            "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs",
            "VARCHAR(255) CHARACTER SET latin1 COLLATE latin1_bin",
            "VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin",
            "VARCHAR(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_bin",
        ],
        // the same on MariaDB, whose default collation before 11.5 is utf8mb4_general_ci
        "mariadb" => vec![
            "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci",
            "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
            "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_nopad_as_cs",
            "VARCHAR(255) CHARACTER SET latin1 COLLATE latin1_bin",
            "VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin",
            "VARCHAR(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_nopad_bin",
        ],
        other => panic!("{other}"),
    }
}

fn token(jti: &str) -> SsfEventToken {
    token_of(ISSUER, jti)
}

fn token_of(issuer: &str, jti: &str) -> SsfEventToken {
    let claims = json!({ "jti": jti, "iss": issuer, "iat": 1, "events": { "e": {} } });
    SsfEventToken::from_claims(claims.as_object().unwrap().clone()).unwrap()
}

fn claims(issuer: &str, subject: Option<&str>, session: Option<&str>, issued_at: Option<SystemTime>) -> SsfTokenClaims {
    SsfTokenClaims {
        issuer: Some(issuer.to_owned()),
        subject: subject.map(str::to_owned),
        session_id: session.map(str::to_owned),
        issued_at,
    }
}

#[tokio::test]
async fn migration_scripts_lead_to_the_current_schema() {
    for (name, db) in databases().await {
        for migration in SsfSqlSchema::MIGRATIONS {
            for statement in SsfSqlSchema::statements(migration.sql) {
                db.execute(&statement).await.unwrap_or_else(|e| panic!("{name}: {e}"));
            }
        }
        for table in TABLES {
            migrate_identifiers(&*db, table).await;
        }
        let upgrades = SsfSqlSchema::processed_set_upgrades(PREFIX);
        assert!(
            SsfSqlSchema::missing_upgrades(&*db, "EASYSSF_PROCESSED_SET", &upgrades)
                .await
                .is_empty(),
            "{name}"
        );
        assert!(db.table_exists("EASYSSF_REVOCATION").await.unwrap());
        assert!(db.table_exists("EASYSSF_POLL_ACK").await.unwrap());
        // the stores work on the migrated tables
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        store.prepare_table(false, None).await.unwrap();
        assert!(store.claim(&token("1")).await.unwrap().is_granted());
    }
}

#[tokio::test]
async fn missing_columns_are_added_where_tables_may_be_created_and_reported_otherwise() {
    for (name, db) in databases().await {
        // the table of 0.1.0
        for statement in SsfSqlSchema::statements(SsfSqlSchema::MIGRATIONS[0].sql) {
            db.execute(&statement).await.unwrap();
        }
        migrate_identifiers(&*db, "EASYSSF_PROCESSED_SET").await;
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let error = store
            .prepare_table(false, Some("do something"))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("predates this release"), "{name}: {error}");
        assert!(
            error.contains("STATE") && error.contains("RENAME COLUMN") && error.contains("do something"),
            "{name}: {error}"
        );
        store.prepare_table(true, None).await.unwrap();
        assert!(
            SsfSqlSchema::missing_upgrades(
                &*db,
                "EASYSSF_PROCESSED_SET",
                &SsfSqlSchema::processed_set_upgrades(PREFIX)
            )
            .await
            .is_empty()
        );
        assert!(store.claim(&token("1")).await.unwrap().is_granted(), "{name}");
    }
}

#[tokio::test]
async fn table_of_0dot3dot0_is_upgraded_by_renaming_the_column() {
    for (name, db) in databases().await {
        for migration in &SsfSqlSchema::MIGRATIONS[..2] {
            for statement in SsfSqlSchema::statements(migration.sql) {
                db.execute(&statement).await.unwrap();
            }
        }
        migrate_identifiers(&*db, "EASYSSF_PROCESSED_SET").await;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        db.update(
            "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, PROCESSED_AT, STATE) VALUES (?, ?, ?, ?)",
            &["https://t.example".into(), "old".into(), now.into(), "PROCESSED".into()],
        )
        .await
        .unwrap();
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        store.prepare_table(true, None).await.unwrap();
        assert_eq!(
            store.claim(&token("old")).await.unwrap(),
            SsfJtiClaim::Processed,
            "{name}: the row survived the rename"
        );
    }
}

#[tokio::test]
async fn preparing_tables_is_repeatable_and_reports_missing_tables() {
    for (name, db) in databases().await {
        let store = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(60));
        let error = store
            .prepare_table(false, Some("or else"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("does not exist") && error.contains("or else"),
            "{name}: {error}"
        );
        store.prepare_table(true, None).await.unwrap();
        store.prepare_table(true, None).await.unwrap();
        store.prepare_table(false, None).await.unwrap();
        let acks = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        acks.prepare_table(true, None).await.unwrap();
        acks.prepare_table(false, None).await.unwrap();
    }
}

#[tokio::test]
async fn table_prefix_is_configurable_but_restricted() {
    for (_, db) in databases().await {
        let store = SqlSsfJtiDedupStore::new(db.clone(), "X_");
        assert_eq!(store.table(), "X_PROCESSED_SET");
        store.prepare_table(true, None).await.unwrap();
        assert!(db.table_exists("X_PROCESSED_SET").await.unwrap());
    }
    assert!(std::panic::catch_unwind(|| SsfSqlSchema::processed_set_table("bad prefix")).is_err());
}

#[tokio::test]
async fn set_is_seen_before_once_it_was_recorded() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let set = token("1");
        let claim = store.claim(&set).await.unwrap();
        assert!(claim.is_granted(), "{name}");
        store.processed(&set, claim).await.unwrap();
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::Processed);
        // another issuer with the same jti is another SET
        let other = SsfEventToken::from_claims(
            json!({ "jti": "1", "iss": "https://other.example", "iat": 1, "events": { "e": {} } })
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert!(store.claim(&other).await.unwrap().is_granted());
    }
}

#[tokio::test]
async fn processed_sets_are_shared_between_instances() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let first = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let second = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let set = token("1");
        let claim = first.claim(&set).await.unwrap();
        first.processed(&set, claim).await.unwrap();
        assert_eq!(second.claim(&set).await.unwrap(), SsfJtiClaim::Processed, "{name}");
    }
}

#[tokio::test]
async fn claim_tells_whether_another_instance_is_on_the_set() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let first = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let second = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let set = token("1");
        let claim = first.claim(&set).await.unwrap();
        assert_eq!(second.claim(&set).await.unwrap(), SsfJtiClaim::InProgress, "{name}");
        first.forget(&set, claim).await.unwrap();
        assert!(second.claim(&set).await.unwrap().is_granted());
    }
}

#[tokio::test]
async fn abandoned_claim_is_taken_over_after_the_lease() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX)
            .with_lease(Duration::from_secs(60))
            .with_clock(clock.clock());
        let set = token("1");
        let first = store.claim(&set).await.unwrap();
        clock.advance(Duration::from_secs(59));
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::InProgress, "{name}");
        clock.advance(Duration::from_secs(2));
        let second = store.claim(&set).await.unwrap();
        assert!(second.is_granted());
        assert_ne!(second.token(), first.token());
        // renewed claims outlive the lease
        clock.advance(Duration::from_secs(40));
        let renewed = store.renew(&set, second).await.unwrap().unwrap();
        clock.advance(Duration::from_secs(40));
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::InProgress);
        store.processed(&set, renewed).await.unwrap();
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::Processed);
    }
}

#[tokio::test]
async fn late_instance_can_neither_complete_nor_forget_a_claim_taken_over_from_it() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX)
            .with_lease(Duration::from_secs(60))
            .with_clock(clock.clock());
        let set = token("1");
        let first = store.claim(&set).await.unwrap();
        clock.advance(Duration::from_secs(61));
        let second = store.claim(&set).await.unwrap();
        store.processed(&set, first).await.unwrap();
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::InProgress, "{name}");
        store.forget(&set, first).await.unwrap();
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::InProgress);
        assert_eq!(store.renew(&set, first).await.unwrap(), None);
        store.processed(&set, second).await.unwrap();
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::Processed);
    }
}

#[tokio::test]
async fn processed_after_the_purge_records_the_set_again() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX)
            .with_retention(Duration::from_secs(3600))
            .with_clock(clock.clock());
        let set = token("1");
        let claim = store.claim(&set).await.unwrap();
        clock.advance(Duration::from_secs(3601));
        assert_eq!(store.purge_expired().await.unwrap(), 1, "{name}");
        store.processed(&set, claim).await.unwrap();
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::Processed);
    }
}

#[tokio::test]
async fn forgotten_set_is_not_seen_before() {
    for (_, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let set = token("1");
        let claim = store.claim(&set).await.unwrap();
        store.forget(&set, claim).await.unwrap();
        assert!(store.claim(&set).await.unwrap().is_granted());
    }
}

#[tokio::test]
async fn processed_sets_are_forgotten_after_the_retention_time() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX)
            .with_retention(Duration::from_secs(3600))
            .with_clock(clock.clock());
        let set = token("1");
        let claim = store.claim(&set).await.unwrap();
        store.processed(&set, claim).await.unwrap();
        clock.advance(Duration::from_secs(3599));
        assert_eq!(store.claim(&set).await.unwrap(), SsfJtiClaim::Processed, "{name}");
        clock.advance(Duration::from_secs(120));
        // the next claim purges first, at most once a minute
        assert!(store.claim(&set).await.unwrap().is_granted(), "{name}");
    }
}

#[tokio::test]
async fn revoked_session_revokes_its_tokens_whenever_they_were_issued() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600));
        store.revoke_session("https://idp.example", "s1").await.unwrap();
        assert!(
            store.is_session_revoked("https://idp.example", "s1").await.unwrap(),
            "{name}"
        );
        assert!(
            store
                .is_revoked(&claims(
                    "https://idp.example",
                    Some("alice"),
                    Some("s1"),
                    Some(SystemTime::now() + Duration::from_secs(600))
                ))
                .await
                .unwrap()
        );
        assert!(
            !store
                .is_revoked(&claims("https://idp.example", Some("alice"), Some("s2"), None))
                .await
                .unwrap()
        );
        assert!(
            !store
                .is_revoked(&claims("https://other.example", None, Some("s1"), None))
                .await
                .unwrap()
        );
        assert!(!store.is_revoked(&SsfTokenClaims::default()).await.unwrap());
    }
}

#[tokio::test]
async fn revoked_subject_revokes_tokens_issued_up_to_the_revocation() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600));
        let revoked_at = SystemTime::now();
        store
            .revoke_subject("https://idp.example", "alice", revoked_at)
            .await
            .unwrap();
        let stored = store
            .subject_revoked_at("https://idp.example", "alice")
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.duration_since(revoked_at).unwrap_or_default() < Duration::from_millis(2),
            "{name}"
        );
        assert!(
            store
                .is_revoked(&claims(
                    "https://idp.example",
                    Some("alice"),
                    None,
                    Some(revoked_at - Duration::from_secs(1))
                ))
                .await
                .unwrap()
        );
        assert!(
            store
                .is_revoked(&claims("https://idp.example", Some("alice"), None, None))
                .await
                .unwrap()
        );
        assert!(
            !store
                .is_revoked(&claims(
                    "https://idp.example",
                    Some("alice"),
                    None,
                    Some(revoked_at + Duration::from_secs(60))
                ))
                .await
                .unwrap()
        );
        assert!(
            !store
                .is_revoked(&claims("https://idp.example", Some("bob"), Some("s9"), None))
                .await
                .unwrap()
        );
        assert!(
            store
                .subject_revoked_at("https://idp.example", "bob")
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn revocations_are_shared_between_instances() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let first = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600));
        let second = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600));
        first.revoke_session("https://idp.example", "s1").await.unwrap();
        assert!(
            second.is_session_revoked("https://idp.example", "s1").await.unwrap(),
            "{name}"
        );
        // revoking again, from the other instance, extends the expiry and does not fail
        second.revoke_session("https://idp.example", "s1").await.unwrap();
    }
}

#[tokio::test]
async fn event_delivered_late_does_not_shorten_more_recent_revocation() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store =
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600)).with_clock(clock.clock());
        let now = clock.now();
        store.revoke_subject("https://idp.example", "alice", now).await.unwrap();
        store
            .revoke_subject("https://idp.example", "alice", now - Duration::from_secs(600))
            .await
            .unwrap();
        let stored = store
            .subject_revoked_at("https://idp.example", "alice")
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.duration_since(now).unwrap_or_default() < Duration::from_millis(2),
            "{name}"
        );
        assert!(
            store
                .is_revoked(&claims(
                    "https://idp.example",
                    Some("alice"),
                    None,
                    Some(now - Duration::from_secs(300))
                ))
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn revocations_expire_and_are_removed() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store =
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(60)).with_clock(clock.clock());
        store.revoke_session("https://idp.example", "s1").await.unwrap();
        store
            .revoke_subject("https://idp.example", "alice", clock.now())
            .await
            .unwrap();
        clock.advance(Duration::from_secs(59));
        assert!(
            store.is_session_revoked("https://idp.example", "s1").await.unwrap(),
            "{name}"
        );
        clock.advance(Duration::from_secs(2));
        assert!(!store.is_session_revoked("https://idp.example", "s1").await.unwrap());
        assert!(
            store
                .subject_revoked_at("https://idp.example", "alice")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(store.purge_expired().await.unwrap(), 2);
        assert_eq!(store.purge_expired().await.unwrap(), 0);
    }
}

#[tokio::test]
async fn acknowledgements_wait_until_removed_and_are_shared_between_instances() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let first = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        let second = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        first
            .record("https://t.example", SsfPendingAck::ack("1"))
            .await
            .unwrap();
        first
            .record(
                "https://t.example",
                SsfPendingAck::error("2", "invalid_request", Some("bad")),
            )
            .await
            .unwrap();
        first
            .record("https://t.example", SsfPendingAck::ack("2"))
            .await
            .unwrap();
        first
            .record("https://other.example", SsfPendingAck::ack("3"))
            .await
            .unwrap();
        let pending = second.pending("https://t.example", 10).await.unwrap();
        assert_eq!(pending.len(), 2, "{name}");
        assert_eq!(pending[0], SsfPendingAck::ack("1"));
        assert_eq!(
            pending[1],
            SsfPendingAck::error("2", "invalid_request", Some("bad")),
            "recording again changes nothing"
        );
        assert_eq!(second.size("https://t.example").await.unwrap(), 2);
        assert_eq!(second.size("https://nobody.example").await.unwrap(), 0);
        second
            .remove("https://t.example", &["1".to_owned(), "missing".to_owned()])
            .await
            .unwrap();
        assert_eq!(first.pending("https://t.example", 10).await.unwrap()[0].jti, "2");
        assert_eq!(first.size("https://other.example").await.unwrap(), 1);
    }
}

#[tokio::test]
async fn many_acknowledgements_are_listed_with_a_limit_and_removed_in_chunks() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfPollAckStore::new(db.clone(), PREFIX)
            .with_delete_batch_size(3)
            .with_clock(clock.clock());
        let jtis: Vec<String> = (0..10).map(|i| format!("jti-{i:02}")).collect();
        for jti in &jtis {
            store
                .record("https://t.example", SsfPendingAck::ack(jti))
                .await
                .unwrap();
            clock.advance(Duration::from_millis(1));
        }
        let pending = store.pending("https://t.example", 4).await.unwrap();
        assert_eq!(
            pending.iter().map(|a| a.jti.as_str()).collect::<Vec<_>>(),
            &jtis[..4],
            "{name}: oldest first"
        );
        store.remove("https://t.example", &jtis[..7]).await.unwrap();
        assert_eq!(store.size("https://t.example").await.unwrap(), 3);
        store.remove("https://t.example", &[]).await.unwrap();
    }
}

#[tokio::test]
async fn long_error_descriptions_are_cut() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        let long = "x".repeat(2000);
        store
            .record(
                "https://t.example",
                SsfPendingAck::error("1", "invalid_request", Some(&long)),
            )
            .await
            .unwrap();
        let pending = store.pending("https://t.example", 1).await.unwrap();
        assert_eq!(pending[0].error_description.as_ref().unwrap().len(), 1024, "{name}");
    }
}

#[tokio::test]
async fn acknowledgements_are_forgotten_after_the_retention_time() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfPollAckStore::new(db.clone(), PREFIX)
            .with_retention(Duration::from_secs(3600))
            .with_clock(clock.clock());
        store
            .record("https://t.example", SsfPendingAck::ack("old"))
            .await
            .unwrap();
        clock.advance(Duration::from_secs(3601));
        assert_eq!(store.purge_expired().await.unwrap(), 1, "{name}");
        assert_eq!(store.size("https://t.example").await.unwrap(), 0);
    }
}

#[tokio::test]
async fn purge_expired_deletes_only_the_expired_rows() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX)
            .with_retention(Duration::from_secs(3600))
            .with_clock(clock.clock());
        let old = token("old");
        let claim = store.claim(&old).await.unwrap();
        store.processed(&old, claim).await.unwrap();
        clock.advance(Duration::from_secs(3000));
        let recent = token("recent");
        let claim = store.claim(&recent).await.unwrap();
        store.processed(&recent, claim).await.unwrap();
        clock.advance(Duration::from_secs(700));
        assert_eq!(store.purge_expired().await.unwrap(), 1, "{name}");
        assert_eq!(store.claim(&recent).await.unwrap(), SsfJtiClaim::Processed);
        assert!(store.claim(&old).await.unwrap().is_granted());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_purges_all_stores_and_runs_only_when_enabled() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let dedup = Arc::new(
            SqlSsfJtiDedupStore::new(db.clone(), PREFIX)
                .with_retention(Duration::from_secs(60))
                .with_clock(clock.clock()),
        );
        let revocations = Arc::new(
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(60)).with_clock(clock.clock()),
        );
        let acks = Arc::new(
            SqlSsfPollAckStore::new(db.clone(), PREFIX)
                .with_retention(Duration::from_secs(60))
                .with_clock(clock.clock()),
        );
        let set = token("1");
        let claim = dedup.claim(&set).await.unwrap();
        dedup.processed(&set, claim).await.unwrap();
        revocations.revoke_session("https://idp.example", "s1").await.unwrap();
        acks.record("https://t.example", SsfPendingAck::ack("1")).await.unwrap();
        let stores: Vec<Arc<dyn SsfExpiringStore>> = vec![dedup.clone(), revocations.clone(), acks.clone()];
        let cleanup = SqlSsfStoreCleanup::new(stores, Duration::from_millis(20));
        assert!(cleanup.is_enabled());
        assert_eq!(cleanup.purge_expired().await, 0, "{name}");
        clock.advance(Duration::from_secs(61));
        cleanup.start();
        assert!(cleanup.is_running());
        easyssf_test::eventually(Duration::from_secs(5), "the purge", || {
            futures_lite_block_on(acks.size("https://t.example")) == 0
        })
        .await;
        cleanup.stop().await;
        assert!(!cleanup.is_running());
        assert!(dedup.claim(&set).await.unwrap().is_granted());
        assert!(
            !revocations
                .is_session_revoked("https://idp.example", "s1")
                .await
                .unwrap()
        );
        let off = SqlSsfStoreCleanup::new(vec![dedup.clone()], Duration::ZERO);
        assert!(!off.is_enabled());
        off.start();
        assert!(!off.is_running());
    }
}

/// Runs a store call from a sync closure, for `eventually`.
fn futures_lite_block_on<F: std::future::Future<Output = Result<usize, easyssf_receiver::BoxError>> + Send>(
    future: F,
) -> usize {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future)).unwrap_or(usize::MAX)
}

#[tokio::test]
async fn reports_duplicate_keys_missing_tables_and_other_failures() {
    for (name, db) in databases().await {
        assert!(!db.table_exists("EASYSSF_PROCESSED_SET").await.unwrap(), "{name}");
        create_tables(&*db).await;
        assert!(db.table_exists("EASYSSF_PROCESSED_SET").await.unwrap());
        let insert = "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, ?, ?)";
        let args: [SsfSqlValue; 4] = ["i".into(), "j".into(), "PROCESSED".into(), 1_i64.into()];
        assert_eq!(db.update(insert, &args).await.unwrap(), 1);
        let error = db.update(insert, &args).await.unwrap_err();
        assert!(error.is_duplicate_key(), "{name}: {error}");
        let error = db
            .update("INSERT INTO NOWHERE (X) VALUES (?)", &["x".into()])
            .await
            .unwrap_err();
        assert!(matches!(error, SsfSqlError::Failed { .. }), "{name}: {error}");
        assert!(db.query("SELECT * FROM NOWHERE", None, &[]).await.is_err());
        assert!(
            db.update("SELECT ?", &[])
                .await
                .unwrap_err()
                .to_string()
                .contains("placeholder")
        );
        let rows = db
            .query(
                "SELECT JTI, STATE_CHANGED_AT, NULL FROM EASYSSF_PROCESSED_SET WHERE ISSUER = ?",
                None,
                &["i".into()],
            )
            .await
            .unwrap();
        assert_eq!(rows[0].string(0).as_deref(), Some("j"));
        assert_eq!(rows[0].i64(1), Some(1));
        assert_eq!(rows[0].columns[2], SsfSqlValue::Null);
    }
}

async fn seen_before(store: &SqlSsfJtiDedupStore, set: &SsfEventToken) -> bool {
    match store.claim(set).await.unwrap() {
        SsfJtiClaim::Processed => true,
        claim => {
            assert!(claim.is_granted());
            store.processed(set, claim).await.unwrap();
            false
        }
    }
}

fn jtis(pending: Vec<SsfPendingAck>) -> Vec<String> {
    let mut jtis: Vec<String> = pending.into_iter().map(|ack| ack.jti).collect();
    jtis.sort();
    jtis
}

#[tokio::test]
async fn sets_whose_identifiers_differ_only_in_case_or_accents_are_different_sets() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        // RFC 7519, section 4.1.7: a jti is a case-sensitive string
        assert!(!seen_before(&store, &token("order-A")).await, "{name}");
        assert!(!seen_before(&store, &token("order-a")).await, "{name}");
        assert!(!seen_before(&store, &token("ord\u{e9}r-a")).await, "{name}");
        assert!(
            !seen_before(&store, &token_of("https://T.example", "order-A")).await,
            "{name}"
        );
        assert_eq!(count(&*db, "EASYSSF_PROCESSED_SET").await, 4, "{name}");
        assert!(seen_before(&store, &token("order-a")).await, "{name}");
    }
}

#[tokio::test]
async fn acknowledgements_whose_identifiers_differ_only_in_case_are_kept_and_removed_apart() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        store.record(ISSUER, SsfPendingAck::ack("order-A")).await.unwrap();
        store.record(ISSUER, SsfPendingAck::ack("order-a")).await.unwrap();
        store
            .record("https://T.example", SsfPendingAck::ack("order-A"))
            .await
            .unwrap();
        assert_eq!(
            jtis(store.pending(ISSUER, 10).await.unwrap()),
            ["order-A", "order-a"],
            "{name}"
        );
        store.remove(ISSUER, &["order-A".to_owned()]).await.unwrap();
        assert_eq!(jtis(store.pending(ISSUER, 10).await.unwrap()), ["order-a"], "{name}");
        assert_eq!(store.size("https://T.example").await.unwrap(), 1, "{name}");
    }
}

#[tokio::test]
async fn revocation_of_a_session_does_not_revoke_one_whose_id_differs_only_in_case() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store =
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600)).with_clock(clock.clock());
        store.revoke_session(ISSUER, "session-A").await.unwrap();
        store.revoke_subject(ISSUER, "Alice", clock.now()).await.unwrap();
        assert!(store.is_session_revoked(ISSUER, "session-A").await.unwrap(), "{name}");
        assert!(!store.is_session_revoked(ISSUER, "session-a").await.unwrap(), "{name}");
        assert!(
            !store
                .is_session_revoked("https://T.example", "session-A")
                .await
                .unwrap(),
            "{name}"
        );
        assert!(
            store.subject_revoked_at(ISSUER, "alice").await.unwrap().is_none(),
            "{name}"
        );
        assert!(
            store.subject_revoked_at(ISSUER, "Alice").await.unwrap().is_some(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn existing_tables_require_explicit_collation_changes() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let creates = [
            SsfSqlSchema::create_processed_set_table(PREFIX),
            SsfSqlSchema::create_revocation_table(PREFIX),
            SsfSqlSchema::create_poll_ack_table(PREFIX),
        ];
        let changeable = name == "mysql" || name == "mariadb";
        let types = types_that_compare_inexactly(name, &*db).await;
        assert!(!types.is_empty());
        for column_type in types {
            for (table, create) in TABLES.iter().zip(&creates) {
                let what = format!("{name}: {table} as {column_type}");
                assert!(
                    SsfSqlSchema::compares_identifiers_exactly(&*db, table).await.unwrap(),
                    "{what}"
                );
                db.execute(&format!("DROP TABLE {table}")).await.unwrap();
                // the table as a database with such a collation creates it
                for statement in create {
                    let mut statement = statement.clone();
                    for column in ["ISSUER", "JTI", "ID"] {
                        statement = statement.replace(
                            &format!(" {column} VARCHAR(255) NOT NULL"),
                            &format!(" {column} {column_type} NOT NULL"),
                        );
                    }
                    db.execute(&statement).await.unwrap_or_else(|e| panic!("{what}: {e}"));
                }
                // even where tables may be created, startup does not rebuild one that exists
                let error = SsfSqlSchema::prepare_table(&*db, table, create, &[], true, None)
                    .await
                    .expect_err(&what)
                    .to_string();
                assert!(error.contains(table), "{what}: {error}");
                assert!(
                    error.contains("schema-mysql.sql") && error.contains("schema-mariadb.sql"),
                    "{what}: {error}"
                );
                // the statements as they are run, not as a list is printed
                assert!(!error.contains("[ALTER"), "{what}: {error}");
                if changeable {
                    assert!(
                        error.contains("Could not check Unicode support")
                            || error.contains(&format!("Run: ALTER TABLE {table} MODIFY ISSUER")),
                        "{what}: {error}"
                    );
                }
                assert_eq!(count(&*db, table).await, 0, "{what}");
                if changeable {
                    migrate_identifiers(&*db, table).await;
                    assert!(
                        SsfSqlSchema::compares_identifiers_exactly(&*db, table).await.unwrap(),
                        "{what}"
                    );
                } else {
                    db.execute(&format!("DROP TABLE {table}")).await.unwrap();
                }
                SsfSqlSchema::prepare_table(&*db, table, create, &[], true, None)
                    .await
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
            }
        }
    }
}

/// Fails the statements that contain a text as a database does that takes too long.
struct TimingOut {
    db: Arc<dyn SsfSqlOperations>,
    failing: &'static str,
}

impl TimingOut {
    fn fail(&self, sql: &str) -> Result<(), SsfSqlError> {
        if sql.contains(self.failing) {
            return Err(SsfSqlError::failed(sql, "Query timed out", Some("HYT00".to_owned())));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl SsfSqlOperations for TimingOut {
    async fn update(&self, sql: &str, args: &[SsfSqlValue]) -> Result<u64, SsfSqlError> {
        self.fail(sql)?;
        self.db.update(sql, args).await
    }

    async fn query(
        &self,
        sql: &str,
        max_rows: Option<usize>,
        args: &[SsfSqlValue],
    ) -> Result<Vec<SsfSqlRow>, SsfSqlError> {
        self.fail(sql)?;
        self.db.query(sql, max_rows, args).await
    }

    async fn execute(&self, sql: &str) -> Result<(), SsfSqlError> {
        panic!("The table must not be changed: {sql}");
    }

    async fn table_exists(&self, table: &str) -> Result<bool, SsfSqlError> {
        self.db.table_exists(table).await
    }

    async fn database_product_name(&self) -> Result<Option<String>, SsfSqlError> {
        Ok(Some("MySQL".to_owned()))
    }
}

#[tokio::test]
async fn probe_that_fails_for_another_reason_than_its_characters_does_not_pass_for_a_table_to_change() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let table = SsfSqlSchema::poll_ack_table(PREFIX);
        for failing in ["INSERT", " IN ("] {
            let timing_out = TimingOut {
                db: db.clone(),
                failing,
            };
            let create = SsfSqlSchema::create_poll_ack_table(PREFIX);
            let error = SsfSqlSchema::prepare_table(&timing_out, &table, &create, &[], true, None)
                .await
                .expect_err(failing);
            assert_eq!(error.sqlstate(), Some("HYT00"), "{name}: {failing}");
            let message = error.to_string();
            assert!(
                message.contains("Could not check Unicode support") && message.contains("Query timed out"),
                "{name}: {message}"
            );
            assert!(!message.contains("ALTER TABLE"), "{name}: {message}");
            // the probe leaves no row behind
            assert_eq!(count(&*db, &table).await, 0, "{name}: {failing}");
        }
    }
}

#[tokio::test]
async fn identifiers_outside_of_the_basic_multilingual_plane_are_kept() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        // "one" and U+1F600, which utf8mb3 of MySQL and MariaDB does not keep
        let jti = "one\u{1F600}";
        let dedup = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        assert!(!seen_before(&dedup, &token(jti)).await, "{name}");
        assert!(seen_before(&dedup, &token(jti)).await, "{name}");
        let acks = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        acks.record(ISSUER, SsfPendingAck::ack(jti)).await.unwrap();
        assert_eq!(jtis(acks.pending(ISSUER, 10).await.unwrap()), [jti], "{name}");
        let revocations = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600));
        revocations.revoke_session(ISSUER, jti).await.unwrap();
        assert!(revocations.is_session_revoked(ISSUER, jti).await.unwrap(), "{name}");
    }
}

#[tokio::test]
async fn identifiers_that_differ_in_a_trailing_space_or_in_the_way_an_accent_is_written_are_different_ones() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let dedup = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        // a jti is compared as it is, code point for code point (RFC 7519, section 4.1.7, and
        // section 7.1 on comparing strings: no Unicode Normalization)
        for jti in ["order-X", "order-X ", "caf\u{e9}", "cafe\u{301}", "ca\u{200B}f\u{e9}"] {
            assert!(!seen_before(&dedup, &token(jti)).await, "{name}: {jti:?}");
        }
        assert!(
            !seen_before(&dedup, &token_of(&format!("{ISSUER} "), "order-X")).await,
            "{name}"
        );
        assert_eq!(count(&*db, "EASYSSF_PROCESSED_SET").await, 6, "{name}");
        assert!(seen_before(&dedup, &token("order-X ")).await, "{name}");

        let acks = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        for jti in ["order-X", "order-X ", "caf\u{e9}", "cafe\u{301}"] {
            acks.record(ISSUER, SsfPendingAck::ack(jti)).await.unwrap();
        }
        acks.remove(ISSUER, &["order-X".to_owned(), "caf\u{e9}".to_owned()])
            .await
            .unwrap();
        assert_eq!(
            jtis(acks.pending(ISSUER, 10).await.unwrap()),
            ["cafe\u{301}", "order-X "],
            "{name}"
        );

        let revocations = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600));
        revocations.revoke_session(ISSUER, "session-X").await.unwrap();
        revocations.revoke_session(ISSUER, "caf\u{e9}").await.unwrap();
        assert!(
            !revocations.is_session_revoked(ISSUER, "session-X ").await.unwrap(),
            "{name}"
        );
        assert!(
            !revocations.is_session_revoked(ISSUER, "cafe\u{301}").await.unwrap(),
            "{name}"
        );
        assert!(
            revocations.is_session_revoked(ISSUER, "caf\u{e9}").await.unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn error_description_a_database_does_not_keep_is_stored_with_the_characters_replaced() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let store = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        // U+0000, which PostgreSQL takes in no text column
        store
            .record(
                ISSUER,
                SsfPendingAck::error("jti-1", "invalid_request", Some("The SET has the jti 'a\0b'")),
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // 1024 characters, the last one outside of the Basic Multilingual Plane
        let long = format!("{}\u{1F600}", "x".repeat(1023));
        store
            .record(ISSUER, SsfPendingAck::error("jti-2", "invalid_request", Some(&long)))
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut pending = store.pending(ISSUER, 10).await.unwrap();
        pending.sort_by(|a, b| a.jti.cmp(&b.jti));
        assert_eq!(
            pending[0].error_description.as_deref(),
            Some("The SET has the jti 'a\u{FFFD}b'"),
            "{name}"
        );
        assert_eq!(pending[1].error_description.as_deref(), Some(long.as_str()), "{name}");
    }
}

#[tokio::test]
async fn legacy_error_description_requires_explicit_migration() {
    for (name, db) in databases().await {
        if name != "mysql" && name != "mariadb" {
            continue;
        }
        create_tables(&*db).await;
        let table = SsfSqlSchema::poll_ack_table(PREFIX);
        let description = "The SET has the jti 'a\u{FFFD}b \u{436} \u{1F600}'";
        // the identifiers are exact, the description is as the installation created it
        db.execute(&format!(
            "ALTER TABLE {table} MODIFY ERROR_DESCRIPTION VARCHAR(1024) CHARACTER SET latin1"
        ))
        .await
        .unwrap();
        let store = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        let error = store.prepare_table(false, None).await.unwrap_err().to_string();
        assert!(error.contains(&table), "{name}: {error}");
        migrate_identifiers(&*db, &table).await;
        store.prepare_table(false, None).await.unwrap();
        store
            .record(
                ISSUER,
                SsfPendingAck::error("jti-\u{436}", "invalid_request", Some(description)),
            )
            .await
            .unwrap();
        let pending = store.pending(ISSUER, 10).await.unwrap();
        assert_eq!(pending.len(), 1, "{name}");
        assert_eq!(pending[0].jti, "jti-\u{436}", "{name}");
        assert_eq!(pending[0].error_description.as_deref(), Some(description), "{name}");
    }
}

/// The SHA-256 the store keeps for 300 times `s`, as the Java library computes it.
const HASH_OF_LONG_SESSION: &str = "d7461b444dfad14e0f5c7a27f9dda13c04df7eded2f9e1e29b20233a2df268ba";

async fn kinds(db: &dyn SsfSqlOperations, column: &str, value: &str) -> Vec<String> {
    let mut kinds: Vec<String> = db
        .query(
            &format!("SELECT KIND FROM EASYSSF_REVOCATION WHERE {column} = ?"),
            None,
            &[value.into()],
        )
        .await
        .unwrap()
        .iter()
        .filter_map(|row| row.string(0))
        .collect();
    kinds.sort();
    kinds
}

#[tokio::test]
async fn sessions_and_subjects_whose_id_a_column_cannot_keep_are_revoked_like_any_other() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store =
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600)).with_clock(clock.clock());
        let now = clock.now();
        // longer than the column, and U+0000, which PostgreSQL keeps in no text column
        let long_session = "s".repeat(300);
        let nul_session = "session-\0-1";
        let long_subject = format!("https://idp.example/users/{}", "u".repeat(300));
        store
            .revoke_session(ISSUER, &long_session)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        store
            .revoke_session(ISSUER, nul_session)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        store.revoke_subject(ISSUER, &long_subject, now).await.unwrap();
        // revoked again: the same row
        store.revoke_session(ISSUER, &long_session).await.unwrap();
        assert_eq!(count(&*db, "EASYSSF_REVOCATION").await, 3, "{name}");
        assert!(store.is_session_revoked(ISSUER, &long_session).await.unwrap(), "{name}");
        assert!(store.is_session_revoked(ISSUER, nul_session).await.unwrap(), "{name}");
        assert!(
            store.subject_revoked_at(ISSUER, &long_subject).await.unwrap().is_some(),
            "{name}"
        );
        assert!(
            store
                .is_revoked(&claims(
                    ISSUER,
                    Some(&long_subject),
                    None,
                    Some(now - Duration::from_secs(1))
                ))
                .await
                .unwrap(),
            "{name}"
        );
        // not the ones that share what a column would have kept of them
        for other in [
            "s".repeat(301),
            "s".repeat(255),
            "session-\0-2".to_owned(),
            "session-".to_owned(),
        ] {
            assert!(!store.is_session_revoked(ISSUER, &other).await.unwrap(), "{name}");
        }
        assert!(
            store
                .subject_revoked_at(ISSUER, &format!("{long_subject}x"))
                .await
                .unwrap()
                .is_none(),
            "{name}"
        );
        // an issuer is kept the same way
        let long_issuer = format!("https://idp.example/{}", "t".repeat(300));
        store.revoke_session(&long_issuer, "session-1").await.unwrap();
        assert!(
            store.is_session_revoked(&long_issuer, "session-1").await.unwrap(),
            "{name}"
        );
        assert!(
            !store
                .is_session_revoked(&format!("{long_issuer}x"), "session-1")
                .await
                .unwrap(),
            "{name}"
        );
        // an id of 255 characters is kept as it is
        let fits = "k".repeat(255);
        store.revoke_session(ISSUER, &fits).await.unwrap();
        assert_eq!(kinds(&*db, "ID", &fits).await, ["SESSION"], "{name}");
    }
}

#[tokio::test]
async fn session_whose_id_looks_like_the_hash_of_another_is_not_revoked_with_it() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let store =
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600)).with_clock(clock.clock());
        let now = clock.now();
        let long_session = "s".repeat(300);
        let hash = HASH_OF_LONG_SESSION;
        store.revoke_session(ISSUER, &long_session).await.unwrap();
        store.revoke_subject(ISSUER, &long_session, now).await.unwrap();
        assert_eq!(kinds(&*db, "ID", hash).await, ["SESSION/ID", "SUBJECT/ID"], "{name}");
        // the text the row of the long id holds is the id of another session
        assert!(!store.is_session_revoked(ISSUER, hash).await.unwrap(), "{name}");
        assert!(
            store.subject_revoked_at(ISSUER, hash).await.unwrap().is_none(),
            "{name}"
        );
        let before = Some(now - Duration::from_secs(1));
        let after = Some(now + Duration::from_secs(60));
        assert!(
            !store
                .is_revoked(&claims(ISSUER, Some(hash), Some(hash), before))
                .await
                .unwrap(),
            "{name}"
        );
        assert!(store.is_session_revoked(ISSUER, &long_session).await.unwrap(), "{name}");
        assert!(
            store
                .is_revoked(&claims(ISSUER, None, Some(&long_session), after))
                .await
                .unwrap(),
            "{name}"
        );
        assert!(
            !store
                .is_revoked(&claims(ISSUER, Some(&long_session), None, after))
                .await
                .unwrap(),
            "{name}"
        );
        // which can be revoked on its own
        store.revoke_session(ISSUER, hash).await.unwrap();
        assert!(store.is_session_revoked(ISSUER, hash).await.unwrap(), "{name}");
        assert_eq!(count(&*db, "EASYSSF_REVOCATION").await, 3, "{name}");
        // an issuer is kept the same way
        let long_issuer = format!("https://idp.example/{}", "t".repeat(300));
        store.revoke_session(&long_issuer, "session-1").await.unwrap();
        store.revoke_session(&long_issuer, &long_session).await.unwrap();
        assert!(!store.is_session_revoked(&long_issuer, hash).await.unwrap(), "{name}");
        assert!(
            store.is_session_revoked(&long_issuer, &long_session).await.unwrap(),
            "{name}"
        );
        let rows = db
            .query(
                "SELECT KIND, ISSUER FROM EASYSSF_REVOCATION WHERE KIND LIKE 'SESSION/ISS%' ORDER BY KIND",
                None,
                &[],
            )
            .await
            .unwrap();
        let found: Vec<String> = rows.iter().filter_map(|row| row.string(0)).collect();
        assert_eq!(found, ["SESSION/ISS", "SESSION/ISS+ID"], "{name}");
        // the text the rows hold for the issuer is not that issuer
        let kept_issuer = rows[0].string(1).unwrap();
        assert_eq!(kept_issuer.len(), 64, "{name}");
        assert!(
            !store.is_session_revoked(&kept_issuer, "session-1").await.unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn revocations_of_earlier_releases_stay_in_effect_whatever_the_id_looks_like() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let now = clock.now();
        let millis = |time: SystemTime| time.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as i64;
        // 0.9.0 kept every id as it is, under the kinds SESSION and SUBJECT
        let ids = [
            "ordinary".to_owned(),
            "easyssf:sha256:abc".to_owned(),
            format!("easyssf:sha256:{}", "0".repeat(64)),
            "0".repeat(64),
            "SESSION/ID".to_owned(),
        ];
        for id in &ids {
            for kind in ["SESSION", "SUBJECT"] {
                db.update(
                    "INSERT INTO EASYSSF_REVOCATION (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES (?, ?, ?, ?, ?)",
                    &[
                        kind.into(),
                        ISSUER.into(),
                        id.as_str().into(),
                        millis(now).into(),
                        millis(now + Duration::from_secs(3600)).into(),
                    ],
                )
                .await
                .unwrap();
            }
        }
        let store =
            SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, Duration::from_secs(3600)).with_clock(clock.clock());
        store.prepare_table(false, None).await.unwrap();
        for id in &ids {
            assert!(store.is_session_revoked(ISSUER, id).await.unwrap(), "{name}: {id}");
            assert!(
                store.subject_revoked_at(ISSUER, id).await.unwrap().is_some(),
                "{name}: {id}"
            );
            assert!(
                store
                    .is_revoked(&claims(ISSUER, Some(id), None, Some(now - Duration::from_secs(1))))
                    .await
                    .unwrap(),
                "{name}: {id}"
            );
        }
        // and are renewed in their row
        store.revoke_session(ISSUER, "easyssf:sha256:abc").await.unwrap();
        assert_eq!(count(&*db, "EASYSSF_REVOCATION").await, 2 * ids.len() as i64, "{name}");
    }
}

// ---- schema versions

async fn versions(db: &dyn SsfSqlOperations, table: &str, component: &str) -> Vec<(i64, bool)> {
    let rows = db
        .query(
            &format!("SELECT VERSION, FINISHED_AT FROM {table} WHERE COMPONENT = ? ORDER BY VERSION"),
            None,
            &[component.into()],
        )
        .await
        .unwrap();
    rows.iter()
        .map(|row| (row.i64(0).unwrap(), row.i64(1).is_some()))
        .collect()
}

#[tokio::test]
async fn new_database_gets_all_tables_and_the_versions_of_the_schema() {
    for (name, db) in databases().await {
        let applied = SsfSqlSchema::migrate(db.clone(), PREFIX).await.unwrap();
        assert_eq!(applied.iter().map(|m| m.version).collect::<Vec<_>>(), [1, 2], "{name}");
        assert_eq!(applied[0].description, "baseline");
        assert_eq!(applied[1].description, "exact identifiers");
        for table in TABLES {
            assert!(db.table_exists(table).await.unwrap(), "{name}: {table}");
            // and each compares identifiers exactly, on any database
            SsfSqlSchema::require_exact_identifiers(&*db, table)
                .await
                .unwrap_or_else(|e| panic!("{name}: {table}: {e}"));
        }
        assert_eq!(
            versions(&*db, "EASYSSF_SCHEMA_VERSION", "receiver").await,
            [(1, true), (2, true)],
            "{name}"
        );
        assert_eq!(
            SsfSqlSchema::mismatch(db.clone(), PREFIX).await.unwrap(),
            None,
            "{name}"
        );
        // once more does nothing
        assert!(
            SsfSqlSchema::migrate(db.clone(), PREFIX).await.unwrap().is_empty(),
            "{name}"
        );
        // the stores work on what the migrations made
        let store = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        store.prepare_table(false, None).await.unwrap();
        assert!(store.claim(&token("1")).await.unwrap().is_granted());
        drop_tables(&*db).await;
    }
}

/// Tables without rows in the version table are from a release before the schema had versions.
#[tokio::test]
async fn tables_of_an_earlier_release_are_brought_to_the_baseline_first() {
    for (name, db) in databases().await {
        // the dedup table as 0.1.0 created it, and nothing else
        for statement in SsfSqlSchema::statements(SsfSqlSchema::MIGRATIONS[0].sql) {
            db.execute(&statement).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        db.execute("DROP TABLE EASYSSF_REVOCATION").await.unwrap();
        let upgrades = SsfSqlSchema::processed_set_upgrades(PREFIX);
        assert!(
            !SsfSqlSchema::missing_upgrades(&*db, "EASYSSF_PROCESSED_SET", &upgrades)
                .await
                .is_empty()
        );
        let applied = SsfSqlSchema::migrate(db.clone(), PREFIX).await.unwrap();
        // the baseline was reached without its statements, which would have failed on the table
        // that is there; what came after it is applied
        assert_eq!(applied.iter().map(|m| m.version).collect::<Vec<_>>(), [2], "{name}");
        assert!(
            SsfSqlSchema::missing_upgrades(&*db, "EASYSSF_PROCESSED_SET", &upgrades)
                .await
                .is_empty(),
            "{name}"
        );
        for table in TABLES {
            assert!(db.table_exists(table).await.unwrap(), "{name}: {table}");
            SsfSqlSchema::require_exact_identifiers(&*db, table)
                .await
                .unwrap_or_else(|e| panic!("{name}: {table}: {e}"));
        }
        assert_eq!(
            versions(&*db, "EASYSSF_SCHEMA_VERSION", "receiver").await,
            [(1, true), (2, true)],
            "{name}"
        );
        drop_tables(&*db).await;
    }
}

fn data_config(initialize_schema: &str, issuer: &str) -> easyssf_receiver::config::SsfReceiverConfig {
    toml::from_str(&format!(
        r#"
        transmitter-issuer = "{issuer}"
        expected-audience = "app"
        delivery-method = "poll"
        [poll]
        endpoint-url = "https://t.example/poll"
        [data]
        initialize-schema = "{initialize_schema}"
        "#
    ))
    .unwrap()
}

#[tokio::test]
async fn receiver_that_may_not_change_the_tables_stops_when_they_are_behind() {
    for (name, db) in databases().await {
        // tables kept by other means, without a version table: nothing to compare with
        create_tables(&*db).await;
        let stores = SsfSqlStores::from_config(db.clone(), &data_config("never", ISSUER));
        stores.prepare_tables().await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!db.table_exists("EASYSSF_SCHEMA_VERSION").await.unwrap(), "{name}");
        drop_tables(&*db).await;

        // a database the receiver migrated, at version 1 only
        let migrator = SsfSqlMigrator::new(db.clone(), "EASYSSF_SCHEMA_VERSION", SsfSqlSchema::COMPONENT).unwrap();
        let product = db.database_product_name().await.unwrap();
        let migrations = SsfSqlSchema::migrations(PREFIX, product.as_deref());
        migrator.migrate(&migrations[..1]).await.unwrap();
        for table in TABLES {
            migrate_identifiers(&*db, table).await;
        }
        let error = stores.prepare_tables().await.unwrap_err().to_string();
        assert!(
            error.contains("migration 2 (exact identifiers) was not applied"),
            "{name}: {error}"
        );
        assert!(error.contains("initialize-schema"), "{name}: {error}");
        // and where it may, it brings them there
        let stores = SsfSqlStores::from_config(db.clone(), &data_config("always", ISSUER));
        stores.prepare_tables().await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            SsfSqlSchema::mismatch(db.clone(), PREFIX).await.unwrap(),
            None,
            "{name}"
        );
        drop_tables(&*db).await;
    }
}

#[tokio::test]
async fn migrations_of_a_prefix_name_its_tables_and_constraints() {
    let migrations = SsfSqlSchema::migrations("ssf.X_", Some("PostgreSQL"));
    let baseline = &migrations[0].statements;
    assert!(
        baseline[0].starts_with("CREATE TABLE ssf.X_PROCESSED_SET"),
        "{}",
        baseline[0]
    );
    // a constraint and an index are not qualified with the schema
    assert!(
        baseline[0].contains("CONSTRAINT ssf_X_PROCESSED_SET_PK"),
        "{}",
        baseline[0]
    );
    assert_eq!(
        baseline[1],
        "CREATE INDEX ssf_X_PROCESSED_SET_IX1 ON ssf.X_PROCESSED_SET (STATE_CHANGED_AT)"
    );
    assert!(migrations[1].statements.is_empty());
    assert_eq!(migrations[1].patience, None);
    // the variant of a database, with how long the others wait for it
    for (product, collation) in [("MySQL", "utf8mb4_0900_bin"), ("MariaDB", "utf8mb4_nopad_bin")] {
        let exact = &SsfSqlSchema::migrations(PREFIX, Some(product))[1];
        assert_eq!(exact.statements.len(), 3, "{product}");
        assert!(exact.statements.iter().all(|s| s.contains(collation)), "{product}");
        assert_eq!(exact.patience, Some(Duration::from_secs(30 * 60)), "{product}");
        // what the store names for a table that is refused is what the migration runs
        let named = SsfSqlSchema::exact_identifier_statements("EASYSSF_POLL_ACK", Some(product));
        let squeezed = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(squeezed(&named[0]), squeezed(&exact.statements[2]), "{product}");
    }
    assert_eq!(
        SsfSqlSchema::with_prefix(
            "DROP INDEX IF EXISTS EASYSSF_A_IX1; create index if not exists easyssf_b on EASYSSF_B",
            "EASYSSF_",
            "s.P_"
        ),
        "DROP INDEX IF EXISTS s_P_A_IX1; create index if not exists s_P_b on s.P_B"
    );
    assert_eq!(SsfSqlSchema::database(Some("Microsoft SQL Server")), "sqlserver");
    assert_eq!(SsfSqlSchema::database(Some("SQLite")), "unknown");
    assert_eq!(SsfSqlSchema::database(None), "unknown");
}

fn step(version: u32, statements: &[&str]) -> SsfSqlMigrationStep {
    SsfSqlMigrationStep {
        version,
        description: format!("step {version}"),
        statements: statements.iter().map(|s| (*s).to_owned()).collect(),
        patience: Some(Duration::from_millis(300)),
    }
}

#[tokio::test]
async fn migration_that_fails_stays_started_and_refuses_every_later_start() {
    const VERSION: &str = "MIGRATOR_TEST_VERSION";
    for (name, db) in databases().await {
        let migrator = SsfSqlMigrator::new(db.clone(), VERSION, "receiver").unwrap();
        assert_eq!(migrator.version().await.unwrap(), None);
        assert!(!migrator.started().await.unwrap());
        let one = step(1, &["CREATE TABLE MIGRATOR_TEST_ONE (ID INTEGER NOT NULL)"]);
        let broken = step(
            2,
            &["CREATE TABLE MIGRATOR_TEST_TWO (ID INTEGER NOT NULL)", "THIS IS NO SQL"],
        );
        let three = step(3, &["DROP TABLE MIGRATOR_TEST_ONE"]);
        let all = [three.clone(), one.clone(), broken.clone()];
        let error = migrator.migrate(&all).await.unwrap_err().to_string();
        assert!(
            error.contains("Migration 2 (step 2) failed at: THIS IS NO SQL"),
            "{name}: {error}"
        );
        assert!(
            error.contains("remove the row of version 2 of the component 'receiver'"),
            "{name}: {error}"
        );
        // in the order of their numbers: the first ran, nothing after the one that failed
        assert_eq!(
            versions(&*db, VERSION, "receiver").await,
            [(1, true), (2, false)],
            "{name}"
        );
        assert_eq!(migrator.version().await.unwrap(), Some(1), "{name}");
        assert!(db.table_exists("MIGRATOR_TEST_ONE").await.unwrap(), "{name}");
        assert_eq!(
            migrator.mismatch(&all).await.unwrap().as_deref(),
            Some("migration 2 (step 2) was started and did not finish"),
            "{name}"
        );
        // every later start waits its patience for the instance that started it, and refuses
        let error = migrator.migrate(&all).await.unwrap_err().to_string();
        assert!(
            error.contains("Migration 2 (step 2) was started and did not finish"),
            "{name}: {error}"
        );
        assert!(db.table_exists("MIGRATOR_TEST_ONE").await.unwrap(), "{name}");

        // somebody finished it by hand and says so
        db.update(
            &format!("UPDATE {VERSION} SET FINISHED_AT = 1 WHERE COMPONENT = 'receiver' AND VERSION = 2"),
            &[],
        )
        .await
        .unwrap();
        let applied = migrator.migrate(&all).await.unwrap();
        assert_eq!(applied, [three], "{name}");
        assert_eq!(migrator.mismatch(&all).await.unwrap(), None, "{name}");

        // another component has version numbers of its own in the same table
        let transmitter = SsfSqlMigrator::new(db.clone(), VERSION, SsfSqlMigrator::TRANSMITTER).unwrap();
        assert!(!transmitter.started().await.unwrap(), "{name}");
        transmitter.baseline(&[step(1, &["NOT RUN"])]).await.unwrap();
        assert_eq!(transmitter.version().await.unwrap(), Some(1), "{name}");
        assert_eq!(versions(&*db, VERSION, "receiver").await.len(), 3, "{name}");
        // two migrations with one number are refused, and names that are none
        assert!(migrator.migrate(&[one.clone(), one.clone()]).await.is_err());
        assert!(SsfSqlMigrator::new(db.clone(), "A B", "receiver").is_err());
        assert!(SsfSqlMigrator::new(db.clone(), VERSION, "Receiver").is_err());
        drop_tables(&*db).await;
    }
}

/// Of several instances that start together one applies a migration and the others wait for it.
#[tokio::test]
async fn instances_that_start_together_apply_a_migration_once() {
    for (name, db) in databases().await {
        let starts = (0..4).map(|_| SsfSqlSchema::migrate(db.clone(), PREFIX));
        let results = futures_util::future::join_all(starts).await;
        let mut applied = 0;
        for result in results {
            applied += result.unwrap_or_else(|e| panic!("{name}: {e}")).len();
        }
        assert_eq!(applied, 2, "{name}");
        assert_eq!(
            versions(&*db, "EASYSSF_SCHEMA_VERSION", "receiver").await,
            [(1, true), (2, true)],
            "{name}"
        );
        drop_tables(&*db).await;
    }
}

// ---- an issuer the column cannot keep

#[tokio::test]
async fn issuer_longer_than_its_column_is_refused_with_a_message_that_says_so() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let dedup = SqlSsfJtiDedupStore::new(db.clone(), PREFIX);
        let acks = SqlSsfPollAckStore::new(db.clone(), PREFIX);
        let long = format!("https://t.example/{}", "i".repeat(255));
        let error = dedup.claim(&token_of(&long, "1")).await.unwrap_err().to_string();
        assert!(
            error.contains(
                "An issuer of 273 characters cannot be kept in the table EASYSSF_PROCESSED_SET, which keeps 255"
            ),
            "{name}: {error}"
        );
        // the issuer may be a poll endpoint with a secret in its query: it is not quoted
        assert!(!error.contains("iiii"), "{name}: {error}");
        let claim = SsfJtiClaim::Granted(1);
        assert!(dedup.processed(&token_of(&long, "1"), claim).await.is_err(), "{name}");
        assert!(dedup.forget(&token_of(&long, "1"), claim).await.is_err(), "{name}");
        assert!(dedup.renew(&token_of(&long, "1"), claim).await.is_err(), "{name}");
        let error = acks
            .record(&long, SsfPendingAck::ack("1"))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("EASYSSF_POLL_ACK"), "{name}: {error}");
        assert!(acks.pending(&long, 1).await.is_err(), "{name}");
        assert!(acks.size(&long).await.is_err(), "{name}");
        assert!(acks.remove(&long, &["1".to_owned()]).await.is_err(), "{name}");
        assert_eq!(count(&*db, "EASYSSF_PROCESSED_SET").await, 0, "{name}");
        assert_eq!(count(&*db, "EASYSSF_POLL_ACK").await, 0, "{name}");

        // as long as the column
        let fits = format!("https://t.example/{}", "i".repeat(255 - 18));
        assert_eq!(fits.len(), 255);
        assert!(dedup.claim(&token_of(&fits, "1")).await.unwrap().is_granted(), "{name}");
        acks.record(&fits, SsfPendingAck::ack("1")).await.unwrap();
        assert_eq!(acks.size(&fits).await.unwrap(), 1, "{name}");

        // 255 characters of which one is outside of the Basic Multilingual Plane: kept by the
        // databases that count characters, refused where the count is the one of UTF-16
        let between = format!("https://t.example/{}{}", '\u{1F511}', "i".repeat(255 - 19));
        assert_eq!(between.chars().count(), 255);
        let counts_characters = matches!(name, "postgres" | "mysql" | "mariadb");
        let claimed = dedup.claim(&token_of(&between, "1")).await;
        if counts_characters {
            assert!(claimed.unwrap().is_granted(), "{name}");
        } else {
            let error = claimed.unwrap_err().to_string();
            assert!(
                error.contains("An issuer of 255 characters, 256 in UTF-16 code units,"),
                "{name}: {error}"
            );
        }

        // the receiver asks when it starts, for the issuers of its transmitters
        let stores = SsfSqlStores::from_config(db.clone(), &data_config("never", &long));
        let error = stores.prepare_tables().await.unwrap_err().to_string();
        assert!(error.contains("An issuer of 273 characters"), "{name}: {error}");
        drop_tables(&*db).await;
    }
}

// ---- two instances that record a revocation at the same moment

type AnotherInstance = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

/// The operations of a test with something that happens right after the first update of a
/// revocation that changed no row: what another instance does between two statements of a store.
struct Interleaving {
    real: Arc<dyn SsfSqlOperations>,
    then: tokio::sync::Mutex<Option<AnotherInstance>>,
}

impl Interleaving {
    fn new(real: Arc<dyn SsfSqlOperations>, then: AnotherInstance) -> Arc<Self> {
        Arc::new(Self {
            real,
            then: tokio::sync::Mutex::new(Some(then)),
        })
    }

    async fn interleaved(&self) -> bool {
        self.then.lock().await.is_none()
    }
}

#[async_trait::async_trait]
impl SsfSqlOperations for Interleaving {
    async fn update(&self, sql: &str, args: &[SsfSqlValue]) -> Result<u64, SsfSqlError> {
        let updated = self.real.update(sql, args).await?;
        if updated == 0 && sql.contains("SET REVOKED_AT = ?") {
            let then = self.then.lock().await.take();
            if let Some(then) = then {
                then.await;
            }
        }
        Ok(updated)
    }

    async fn query(
        &self,
        sql: &str,
        max_rows: Option<usize>,
        args: &[SsfSqlValue],
    ) -> Result<Vec<SsfSqlRow>, SsfSqlError> {
        self.real.query(sql, max_rows, args).await
    }

    async fn execute(&self, sql: &str) -> Result<(), SsfSqlError> {
        self.real.execute(sql).await
    }

    async fn table_exists(&self, table: &str) -> Result<bool, SsfSqlError> {
        self.real.table_exists(table).await
    }

    async fn database_product_name(&self) -> Result<Option<String>, SsfSqlError> {
        self.real.database_product_name().await
    }
}

/// Two instances get a revocation of the same subject at the same moment, the events of two
/// sessions for instance. The one with the more recent time finds no row yet, and the other one
/// writes its older row before the first goes on.
#[tokio::test]
async fn most_recent_of_revocations_that_arrive_at_the_same_moment_is_kept() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let now = clock.now();
        let ttl = Duration::from_secs(600);
        let other = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, ttl).with_clock(clock.clock());
        let older = now - Duration::from_secs(60);
        let between = Interleaving::new(
            db.clone(),
            Box::pin(async move {
                other
                    .revoke_subject("https://idp.example", "alice", older)
                    .await
                    .unwrap();
            }),
        );
        let store = SqlSsfTokenRevocationStore::new(between.clone(), PREFIX, ttl).with_clock(clock.clock());

        store.revoke_subject("https://idp.example", "alice", now).await.unwrap();

        assert!(between.interleaved().await, "{name}");
        // a token issued between the two revocations is revoked: the older row alone would let
        // it through
        let stored = store
            .subject_revoked_at("https://idp.example", "alice")
            .await
            .unwrap()
            .unwrap();
        assert!(
            now.duration_since(stored).unwrap_or_default() < Duration::from_millis(2),
            "{name}: the older revocation was kept"
        );
        assert!(
            store
                .is_revoked(&claims(
                    "https://idp.example",
                    Some("alice"),
                    None,
                    Some(now - Duration::from_secs(30))
                ))
                .await
                .unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn revocation_that_loses_the_insert_to_a_more_recent_one_leaves_that_one() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let now = clock.now();
        let ttl = Duration::from_secs(600);
        let other = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, ttl).with_clock(clock.clock());
        let later = now + Duration::from_secs(60);
        let moved = clock.clone();
        let between = Interleaving::new(
            db.clone(),
            Box::pin(async move {
                moved.advance(Duration::from_secs(60));
                other
                    .revoke_subject("https://idp.example", "alice", later)
                    .await
                    .unwrap();
            }),
        );
        // the store began before the other one, and would keep the row until an earlier time
        let began = TestClock::new();
        *began.0.lock().unwrap() = now;
        let store = SqlSsfTokenRevocationStore::new(between.clone(), PREFIX, ttl).with_clock(began.clock());

        store.revoke_subject("https://idp.example", "alice", now).await.unwrap();

        assert!(between.interleaved().await, "{name}");
        let reader = SqlSsfTokenRevocationStore::new(db.clone(), PREFIX, ttl).with_clock(clock.clock());
        let stored = reader
            .subject_revoked_at("https://idp.example", "alice")
            .await
            .unwrap()
            .unwrap();
        assert!(
            later.duration_since(stored).unwrap_or_default() < Duration::from_millis(2),
            "{name}"
        );
        // the second instance recorded its revocation a minute later and keeps it for ten
        // minutes: the first one, which began earlier, did not make that less long
        clock.advance(Duration::from_secs(9 * 60 + 30));
        assert!(
            reader
                .is_revoked(&claims(
                    "https://idp.example",
                    Some("alice"),
                    None,
                    Some(now + Duration::from_secs(15))
                ))
                .await
                .unwrap(),
            "{name}: the revocation was kept for less long"
        );
    }
}

/// A driver that counts the rows an update changed and not the ones it matched, as MySQL does
/// for a row that is the same already.
struct CountsNoChange(Arc<dyn SsfSqlOperations>);

#[async_trait::async_trait]
impl SsfSqlOperations for CountsNoChange {
    async fn update(&self, sql: &str, args: &[SsfSqlValue]) -> Result<u64, SsfSqlError> {
        let updated = self.0.update(sql, args).await?;
        Ok(if sql.starts_with("UPDATE ") { 0 } else { updated })
    }

    async fn query(
        &self,
        sql: &str,
        max_rows: Option<usize>,
        args: &[SsfSqlValue],
    ) -> Result<Vec<SsfSqlRow>, SsfSqlError> {
        self.0.query(sql, max_rows, args).await
    }

    async fn execute(&self, sql: &str) -> Result<(), SsfSqlError> {
        self.0.execute(sql).await
    }

    async fn table_exists(&self, table: &str) -> Result<bool, SsfSqlError> {
        self.0.table_exists(table).await
    }

    async fn database_product_name(&self) -> Result<Option<String>, SsfSqlError> {
        self.0.database_product_name().await
    }
}

/// A revocation that is there already, or a more recent one, then looks like no row. It is
/// recorded all the same, and is not tried until the store gives up.
#[tokio::test]
async fn revocation_that_changes_nothing_is_recorded_whatever_the_driver_counts() {
    for (name, db) in databases().await {
        create_tables(&*db).await;
        let clock = TestClock::new();
        let now = clock.now();
        let store =
            SqlSsfTokenRevocationStore::new(Arc::new(CountsNoChange(db.clone())), PREFIX, Duration::from_secs(600))
                .with_clock(clock.clock());
        store.revoke_subject("https://idp.example", "alice", now).await.unwrap();
        // the same again, and one that was delivered late
        store.revoke_subject("https://idp.example", "alice", now).await.unwrap();
        store
            .revoke_subject("https://idp.example", "alice", now - Duration::from_secs(60))
            .await
            .unwrap();
        let stored = store
            .subject_revoked_at("https://idp.example", "alice")
            .await
            .unwrap()
            .unwrap();
        assert!(
            now.duration_since(stored).unwrap_or_default() < Duration::from_millis(2),
            "{name}"
        );
    }
}
