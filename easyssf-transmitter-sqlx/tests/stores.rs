//! The stores of the transmitter on a database, after `JdbcSsfStreamStoresTests`,
//! `JdbcSsfOutboxStoreTests` and `JdbcSsfTransmitterSchemaTests` of the Java library: on SQLite
//! always, and on PostgreSQL, MySQL and MariaDB when `EASYSSF_DATABASE_TESTS=true` and
//! `EASYSSF_POSTGRES_URL` / `EASYSSF_MYSQL_URL` / `EASYSSF_MARIADB_URL` name the databases
//! (features `postgres`, `mysql`; MariaDB runs on the driver of MySQL).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use easyssf_core::event::subjects;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::sql::{SqlxSsfSqlOperations, SsfSqlError, SsfSqlOperations, SsfSqlRow, SsfSqlScripts, SsfSqlValue};
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest, SsfStreamState};
use easyssf_core::{BoxError, SsfDeliveryMethod, SsfGenericEvent, SsfSubject, event_types};
use easyssf_transmitter::{
    Clock, JwtSsfSetSigner, SsfDeadLetterCause, SsfDefaultSubjects, SsfOutboxEntry, SsfOutboxSettings, SsfOutboxStatus,
    SsfOutboxStore, SsfOutboxUpdate, SsfReceiverRegistration, SsfReceiverRegistrationStore, SsfStreamStore,
    SsfStreamSubjectStore, SsfTransmitter, SsfTransmitterSettings,
};
use easyssf_transmitter_sqlx::{SsfTransmitterSqlSchema, SsfTransmitterSqlStores};
use serde_json::{Map, Value, json};
use url::Url;

const ISSUER: &str = "https://tx.example/tenants/a";
const OTHER: &str = "https://tx.example/tenants/b";
const PREFIX: &str = "EASYSSF_";

/// The databases shared by the tests are used by one test at a time.
static SHARED_DATABASES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Databases {
    databases: Vec<(&'static str, Arc<dyn SsfSqlOperations>)>,
    _shared: Option<tokio::sync::MutexGuard<'static, ()>>,
}

/// Every database the tests run on, each empty: SQLite in memory, and the ones the environment
/// names.
async fn databases() -> Databases {
    let mut all: Vec<(&'static str, Arc<dyn SsfSqlOperations>)> = Vec::new();
    #[allow(unused_mut)]
    let mut shared = None;
    let sqlite = sqlx::sqlite::SqlitePoolOptions::new()
        // one connection: a database in memory is one per connection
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
            all.push(("postgres", Arc::new(SqlxSsfSqlOperations::postgres(pool))));
        }
        #[cfg(feature = "mysql")]
        for (name, variable) in [("mysql", "EASYSSF_MYSQL_URL"), ("mariadb", "EASYSSF_MARIADB_URL")] {
            if let Ok(url) = std::env::var(variable) {
                let pool = sqlx::mysql::MySqlPoolOptions::new()
                    .max_connections(4)
                    .connect(&url)
                    .await
                    .unwrap();
                all.push((name, Arc::new(SqlxSsfSqlOperations::mysql(pool))));
            }
        }
    }
    for (_, db) in &all {
        drop_tables(&**db).await;
    }
    Databases {
        databases: all,
        _shared: shared,
    }
}

async fn drop_tables(db: &dyn SsfSqlOperations) {
    for prefix in [PREFIX, "X_"] {
        for table in SsfTransmitterSqlSchema::TABLES {
            let _ = db.execute(&format!("DROP TABLE {prefix}{table}")).await;
        }
    }
    // the rows of the transmitter only: the receiver has its own there
    let _ = db
        .execute(&format!(
            "DELETE FROM {} WHERE COMPONENT = 'transmitter'",
            SsfSqlScripts::schema_version_table(PREFIX)
        ))
        .await;
    let _ = db
        .execute(&format!("DROP TABLE {}", SsfSqlScripts::schema_version_table("X_")))
        .await;
}

async fn stores(db: &Arc<dyn SsfSqlOperations>) -> SsfTransmitterSqlStores {
    let stores = SsfTransmitterSqlStores::new(db.clone(), PREFIX).unwrap();
    stores.migrate().await.unwrap();
    stores
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// A clock the tests move by hand, on a whole second: a stream is kept to the second.
#[derive(Clone)]
struct TestClock(Arc<Mutex<SystemTime>>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )))
    }

    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }

    fn clock(&self) -> Clock {
        let time = self.0.clone();
        Arc::new(move || *time.lock().unwrap())
    }

    fn advance(&self, duration: Duration) {
        *self.0.lock().unwrap() += duration;
    }
}

// ---- schema

#[tokio::test]
async fn tables_are_created_once_and_are_the_ones_of_the_release() {
    for (name, db) in databases().await.databases {
        let stores = SsfTransmitterSqlStores::new(db.clone(), PREFIX).unwrap();
        // behind before they are there
        assert!(stores.mismatch().await.unwrap().is_some(), "{name}");
        let applied = stores.migrate().await.unwrap();
        assert_eq!(
            applied.iter().map(|step| step.version).collect::<Vec<_>>(),
            [1, 2, 3, 4],
            "{name}"
        );
        for table in SsfTransmitterSqlSchema::TABLES {
            assert!(
                db.table_exists(&format!("{PREFIX}{table}")).await.unwrap(),
                "{name} {table}"
            );
        }
        assert_eq!(stores.mismatch().await.unwrap(), None, "{name}");
        // and nothing the second time
        assert!(stores.migrate().await.unwrap().is_empty(), "{name}");

        // under another prefix as well, with a version table of its own
        let other = SsfTransmitterSqlStores::new(db.clone(), "X_").unwrap();
        assert_eq!(other.migrate().await.unwrap().len(), 4, "{name}");
        assert!(db.table_exists("X_OUTBOX").await.unwrap(), "{name}");
        drop_tables(&*db).await;
    }
    // a prefix that is no name
    let sqlite = databases().await.databases.remove(0).1;
    assert!(SsfTransmitterSqlStores::new(sqlite, "X; DROP TABLE Y").is_err());
}

/// The schema a database that is new gets is the one the migrations lead to: the same
/// statements, but for the comments and the order.
#[test]
fn schema_is_what_the_migrations_lead_to() {
    let normalized = |statement: &str| statement.split_whitespace().collect::<Vec<_>>().join(" ");
    let schema: Vec<String> = SsfSqlScripts::statements(SsfTransmitterSqlSchema::SCHEMA_SQL)
        .iter()
        .map(|statement| normalized(statement))
        .collect();
    let mut tables: HashMap<String, String> = HashMap::new();
    let mut others: Vec<String> = Vec::new();
    for step in SsfTransmitterSqlSchema::migrations(PREFIX) {
        for statement in step.statements {
            let statement = normalized(&statement);
            if let Some(rest) = statement.strip_prefix("CREATE TABLE ") {
                let table = rest.split_whitespace().next().unwrap().to_owned();
                tables.insert(table, statement);
            } else if let Some(rest) = statement.strip_prefix("ALTER TABLE ") {
                // a column that is added is the last one of its table in the schema
                let (table, column) = rest.split_once(" ADD ").unwrap();
                let created = tables.get_mut(table).unwrap();
                let (columns, constraints) = created.split_once(" CONSTRAINT ").unwrap();
                *created = format!("{columns} {column}, CONSTRAINT {constraints}");
            } else {
                others.push(statement);
            }
        }
    }
    assert_eq!(tables.len(), 5);
    for statement in tables.values().chain(&others) {
        assert!(schema.contains(statement), "{statement}");
    }
    assert_eq!(schema.len(), tables.len() + others.len());
}

// ---- streams

fn stream(
    transmitter_issuer: &str,
    id: &str,
    receiver: &str,
    clock: &TestClock,
) -> easyssf_transmitter::SsfEventStream {
    let request = SsfStreamRequest::builder()
        .delivery(
            SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap())
                .unwrap()
                .with_authorization_header(Some("Bearer push-secret"))
                .with_property("https://vendor.example/batch", 10)
                .unwrap(),
        )
        .events_requested(&["CaepSessionRevoked"])
        .unwrap()
        .description("a stream")
        .property("https://vendor.example/priority", "high")
        .unwrap();
    let configuration = easyssf_core::stream::SsfStreamConfiguration::builder(request.clone())
        .stream_id(id)
        .issuer(transmitter_issuer)
        .audience(&[receiver.to_owned()])
        .events_supported(&[event_types::CAEP_SESSION_REVOKED.to_owned()])
        .build()
        .unwrap();
    easyssf_transmitter::SsfEventStream::of(
        receiver,
        configuration,
        request,
        easyssf_core::stream::SsfStreamStatus::of(id, SsfStreamState::Paused, Some("maintenance")),
        3,
        clock.now(),
        clock.now() + Duration::from_secs(5),
        Some(clock.now() + Duration::from_secs(2)),
    )
}

/// A push endpoint with user information was taken before it was refused. A stream that was kept
/// with one must not keep the streams of its issuer from being read, or no event of the issuer
/// is dispatched: its endpoint counts as not named.
#[tokio::test]
async fn stream_of_before_user_information_was_refused_does_not_keep_the_others_from_being_read() {
    for (name, db) in databases().await.databases {
        let streams = stores(&db).await.streams();
        let clock = TestClock::new();
        streams
            .save(ISSUER, &stream(ISSUER, "legacy", "alice", &clock))
            .await
            .unwrap();
        clock.advance(Duration::from_secs(1));
        streams
            .save(ISSUER, &stream(ISSUER, "s2", "bob", &clock))
            .await
            .unwrap();
        let request = json!({
            "delivery": {
                "method": SsfDeliveryMethod::Push.uri(),
                "endpoint_url": "https://user:pw0rd@receiver.example/push",
                "authorization_header": "Bearer kept",
            }
        });
        let changed = db
            .update(
                &format!("UPDATE {PREFIX}STREAM SET REQUEST = ? WHERE STREAM_ID = ?"),
                &[request.to_string().into(), "legacy".into()],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1, "{name}");

        let all: Vec<String> = streams
            .find_all(ISSUER)
            .await
            .unwrap()
            .iter()
            .map(|stream| stream.stream_id().to_owned())
            .collect();
        assert_eq!(all, ["legacy", "s2"], "{name}");
        let legacy = streams.find(ISSUER, "legacy").await.unwrap().unwrap();
        let delivery = legacy.request().requested_delivery().unwrap().clone();
        assert!(delivery.is_push(), "{name}");
        assert!(delivery.endpoint_url().is_none(), "{name}");
        assert!(!format!("{legacy:?}").contains("pw0rd"), "{name}");
    }
}

#[tokio::test]
async fn stream_is_read_as_it_was_saved() {
    for (name, db) in databases().await.databases {
        let streams = stores(&db).await.streams();
        let clock = TestClock::new();
        assert!(streams.find(ISSUER, "s-1").await.unwrap().is_none(), "{name}");
        assert!(!streams.delete(ISSUER, "s-1").await.unwrap(), "{name}");

        let saved = stream(ISSUER, "s-1", "Acme", &clock);
        streams.save(ISSUER, &saved).await.unwrap();
        // with the header of its pushes, the members nobody defines, its status and its times
        assert_eq!(
            streams.find(ISSUER, "s-1").await.unwrap(),
            Some(saved.clone()),
            "{name}"
        );
        // of this transmitter, under this identifier as it is written
        assert!(streams.find(OTHER, "s-1").await.unwrap().is_none(), "{name}");
        assert!(streams.find(ISSUER, "S-1").await.unwrap().is_none(), "{name}");

        // saved again it is replaced
        let mut changed = stream(ISSUER, "s-1", "Acme", &clock);
        changed = easyssf_transmitter::SsfEventStream::of(
            changed.receiver(),
            changed.configuration().clone(),
            SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll()),
            easyssf_core::stream::SsfStreamStatus::of("s-1", SsfStreamState::Enabled, None),
            4,
            changed.created_at(),
            clock.now() + Duration::from_secs(60),
            None,
        );
        streams.save(ISSUER, &changed).await.unwrap();
        assert_eq!(streams.find(ISSUER, "s-1").await.unwrap(), Some(changed), "{name}");

        // when its receiver was last seen is one column of its own, which a save leaves alone
        let seen = clock.now() + Duration::from_secs(120);
        streams.touch(ISSUER, "s-1", seen).await.unwrap();
        let stale = streams
            .find(ISSUER, "s-1")
            .await
            .unwrap()
            .unwrap()
            .with_last_activity_at(clock.now());
        streams
            .touch(ISSUER, "s-1", seen + Duration::from_secs(1))
            .await
            .unwrap();
        streams.save(ISSUER, &stale).await.unwrap();
        let found = streams.find(ISSUER, "s-1").await.unwrap().unwrap();
        assert_eq!(found.last_activity_at(), seen + Duration::from_secs(1), "{name}");
        streams.touch(ISSUER, "nothing", seen).await.unwrap();

        // in the order they were created in
        clock.advance(Duration::from_secs(1));
        streams
            .save(ISSUER, &stream(ISSUER, "a-2", "Other", &clock))
            .await
            .unwrap();
        streams
            .save(OTHER, &stream(OTHER, "s-9", "Acme", &clock))
            .await
            .unwrap();
        let all = streams.find_all(ISSUER).await.unwrap();
        assert_eq!(
            all.iter().map(|stream| stream.stream_id()).collect::<Vec<_>>(),
            ["s-1", "a-2"],
            "{name}"
        );
        assert!(streams.delete(ISSUER, "s-1").await.unwrap(), "{name}");
        assert_eq!(streams.find_all(ISSUER).await.unwrap().len(), 1, "{name}");
        assert_eq!(streams.find_all(OTHER).await.unwrap().len(), 1, "{name}");
    }
}

// ---- subjects

#[tokio::test]
async fn subject_is_compared_as_a_whole_whatever_the_order_of_its_members() {
    for (name, db) in databases().await.databases {
        let subjects = stores(&db).await.stream_subjects();
        let alice = object(json!({ "format": "iss_sub", "iss": "https://idp", "sub": "alice" }));
        let reordered = object(json!({ "sub": "alice", "iss": "https://idp", "format": "iss_sub" }));
        let other_case = object(json!({ "format": "iss_sub", "iss": "https://idp", "sub": "Alice" }));
        subjects.register(ISSUER, "s", &alice).await.unwrap();
        // noted already
        subjects.register(ISSUER, "s", &reordered).await.unwrap();
        subjects.register(ISSUER, "t", &other_case).await.unwrap();
        let with = |issuer: &'static str, subject: Map<String, Value>| {
            let subjects = subjects.clone();
            async move {
                let mut streams: Vec<String> = subjects
                    .streams_with_any(issuer, &[subject])
                    .await
                    .unwrap()
                    .into_iter()
                    .collect();
                streams.sort();
                streams
            }
        };
        assert_eq!(with(ISSUER, reordered.clone()).await, ["s"], "{name}");
        assert_eq!(with(ISSUER, other_case.clone()).await, ["t"], "{name}");
        assert!(with(OTHER, alice.clone()).await.is_empty(), "{name}");
        let any = subjects
            .streams_with_any(ISSUER, &[alice.clone(), other_case.clone(), subjects::opaque("nobody")])
            .await
            .unwrap();
        assert_eq!(any.len(), 2, "{name}");
        assert!(
            subjects.streams_with_any(ISSUER, &[]).await.unwrap().is_empty(),
            "{name}"
        );

        subjects.unregister(ISSUER, "s", &reordered).await.unwrap();
        assert!(with(ISSUER, alice.clone()).await.is_empty(), "{name}");
        subjects.clear(ISSUER, "t").await.unwrap();
        assert!(with(ISSUER, other_case).await.is_empty(), "{name}");
    }
}

// ---- outbox

fn entry(id: &str, stream_id: &str, jti: &str, delivery: SsfDeliveryMethod, queued_at: SystemTime) -> SsfOutboxEntry {
    SsfOutboxEntry {
        id: id.to_owned(),
        stream_id: stream_id.to_owned(),
        delivery,
        jti: jti.to_owned(),
        event_type: event_types::CAEP_SESSION_REVOKED.to_owned(),
        set: format!("header.{jti}.signature"),
        status: SsfOutboxStatus::Pending,
        attempts: 0,
        next_attempt_at: None,
        last_error: None,
        dead_letter_cause: None,
        generation: 2,
        carried: Default::default(),
        claim: None,
        queued_at,
        settled_at: None,
    }
}

async fn jtis(outbox: &impl SsfOutboxStore, stream_id: &str, status: SsfOutboxStatus) -> Vec<String> {
    outbox
        .entries(ISSUER, stream_id)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.status == status)
        .map(|entry| entry.jti)
        .collect()
}

#[tokio::test]
async fn set_is_queued_once_for_a_stream_and_fetched_acknowledged_and_reported() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let poll = |id: &str, jti: &str| entry(id, "s", jti, SsfDeliveryMethod::Poll, clock.now());

        let first = poll("1", "order-A");
        assert!(outbox.enqueue_if_absent(ISSUER, &first).await.unwrap(), "{name}");
        // the stream has a SET with that jti, whatever its identifier in the outbox is
        assert!(
            !outbox.enqueue_if_absent(ISSUER, &poll("2", "order-A")).await.unwrap(),
            "{name}"
        );
        // a jti that differs in case is another one, and so is the jti of another stream or
        // another transmitter
        assert!(
            outbox.enqueue_if_absent(ISSUER, &poll("3", "order-a")).await.unwrap(),
            "{name}"
        );
        let of_another_stream = entry("4", "t", "order-A", SsfDeliveryMethod::Poll, clock.now());
        assert!(
            outbox.enqueue_if_absent(ISSUER, &of_another_stream).await.unwrap(),
            "{name}"
        );
        assert!(
            outbox.enqueue_if_absent(OTHER, &poll("5", "order-A")).await.unwrap(),
            "{name}"
        );
        assert!(outbox.has(ISSUER, "s", "order-A").await.unwrap(), "{name}");
        assert!(!outbox.has(ISSUER, "s", "order-B").await.unwrap(), "{name}");
        assert!(!outbox.has(ISSUER, "u", "order-A").await.unwrap(), "{name}");

        // as it was queued, the oldest first
        assert_eq!(outbox.entries(ISSUER, "s").await.unwrap()[0], first, "{name}");
        assert!(
            outbox.enqueue_if_absent(ISSUER, &poll("6", "order-C")).await.unwrap(),
            "{name}"
        );
        let pending = outbox.pending_polls(ISSUER, "s", 2).await.unwrap();
        assert_eq!(
            pending.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["order-A", "order-a"],
            "{name}"
        );
        assert_eq!(outbox.count_pending_polls(ISSUER, "s").await.unwrap(), 3, "{name}");

        // acknowledged once, and only what waits
        clock.advance(Duration::from_secs(3));
        let acknowledged = ["order-A".to_owned(), "order-A".to_owned(), "nothing".to_owned()];
        assert_eq!(
            outbox
                .acknowledge(ISSUER, "s", &acknowledged, clock.now())
                .await
                .unwrap(),
            1,
            "{name}"
        );
        assert_eq!(
            outbox
                .acknowledge(ISSUER, "s", &acknowledged, clock.now())
                .await
                .unwrap(),
            0,
            "{name}"
        );
        let delivered = &outbox.entries(ISSUER, "s").await.unwrap()[0];
        assert_eq!(delivered.status, SsfOutboxStatus::Delivered, "{name}");
        assert_eq!(delivered.settled_at, Some(clock.now()), "{name}");
        assert_eq!(
            jtis(&outbox, "t", SsfOutboxStatus::Pending).await,
            ["order-A"],
            "{name}"
        );

        // reported by the receiver: given up with what it said
        let reasons = HashMap::from([
            ("order-a".to_owned(), "{\"err\":\"invalid_request\"}".to_owned()),
            ("order-A".to_owned(), "late".to_owned()),
        ]);
        let refused = outbox.reject(ISSUER, "s", &reasons, clock.now()).await.unwrap();
        assert_eq!(refused.len(), 1, "{name}");
        assert_eq!(refused[0].jti, "order-a", "{name}");
        assert_eq!(refused[0].status, SsfOutboxStatus::DeadLetter, "{name}");
        assert_eq!(
            refused[0].dead_letter_cause,
            Some(SsfDeadLetterCause::ReceiverError),
            "{name}"
        );
        assert_eq!(
            refused[0].last_error.as_deref(),
            Some("{\"err\":\"invalid_request\"}"),
            "{name}"
        );
        assert_eq!(outbox.count_pending_polls(ISSUER, "s").await.unwrap(), 1, "{name}");

        outbox
            .delete(ISSUER, &["6".to_owned(), "nothing".to_owned()])
            .await
            .unwrap();
        assert_eq!(outbox.count_pending_polls(ISSUER, "s").await.unwrap(), 0, "{name}");
        assert_eq!(outbox.entries(ISSUER, "s").await.unwrap().len(), 2, "{name}");
    }
}

#[tokio::test]
async fn set_that_is_due_is_handed_to_one_instance_until_it_says_what_became_of_it() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let (outbox, other_instance) = (stores.outbox(), stores.outbox());
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        for (id, jti) in [("1", "a"), ("2", "b"), ("3", "c")] {
            let pushed = entry(id, "s", jti, SsfDeliveryMethod::Push, clock.now());
            outbox.enqueue_if_absent(ISSUER, &pushed).await.unwrap();
            clock.advance(Duration::from_millis(10));
        }
        // a polled SET and one of another transmitter are not pushed by this one
        let polled = entry("4", "s", "d", SsfDeliveryMethod::Poll, clock.now());
        outbox.enqueue_if_absent(ISSUER, &polled).await.unwrap();
        let of_another = entry("5", "s", "e", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(OTHER, &of_another).await.unwrap();

        let claimed = outbox.claim_due_pushes(ISSUER, clock.now(), 2, lease).await.unwrap();
        assert_eq!(
            claimed.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["a", "b"],
            "{name}"
        );
        // the other instance gets what nobody has
        let others = other_instance
            .claim_due_pushes(ISSUER, clock.now(), 10, lease)
            .await
            .unwrap();
        assert_eq!(
            others.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["c"],
            "{name}"
        );
        assert!(
            outbox
                .claim_due_pushes(ISSUER, clock.now(), 10, lease)
                .await
                .unwrap()
                .is_empty(),
            "{name}"
        );

        // delivered, tried again later, and given up
        let now = clock.now();
        outbox
            .update(ISSUER, "1", None, &SsfOutboxUpdate::Delivered { at: now })
            .await
            .unwrap();
        let retry = SsfOutboxUpdate::Retry {
            attempts: 1,
            next_attempt_at: now + Duration::from_secs(5),
            error: "503".to_owned(),
        };
        outbox.update(ISSUER, "2", None, &retry).await.unwrap();
        let given_up = SsfOutboxUpdate::GivenUp {
            cause: SsfDeadLetterCause::Refused,
            reason: "400 with\u{0} a NUL".to_owned(),
            attempts: 1,
            at: now,
        };
        other_instance.update(ISSUER, "3", None, &given_up).await.unwrap();
        let entries = outbox.entries(ISSUER, "s").await.unwrap();
        assert_eq!(entries[0].status, SsfOutboxStatus::Delivered, "{name}");
        assert_eq!(entries[0].settled_at, Some(now), "{name}");
        assert_eq!(entries[1].status, SsfOutboxStatus::Pending, "{name}");
        assert_eq!(
            (entries[1].attempts, entries[1].last_error.as_deref()),
            (1, Some("503")),
            "{name}"
        );
        assert_eq!(entries[1].next_attempt_at, Some(now + Duration::from_secs(5)), "{name}");
        assert_eq!(entries[2].status, SsfOutboxStatus::DeadLetter, "{name}");
        assert_eq!(
            entries[2].dead_letter_cause,
            Some(SsfDeadLetterCause::Refused),
            "{name}"
        );
        assert_eq!(entries[2].last_error.as_deref(), Some("400 with a NUL"), "{name}");
        // what was settled is not changed by a late word of whoever had it
        outbox.update(ISSUER, "1", None, &SsfOutboxUpdate::Held).await.unwrap();
        assert_eq!(
            outbox.entries(ISSUER, "s").await.unwrap()[0].status,
            SsfOutboxStatus::Delivered,
            "{name}"
        );

        // not due before its next attempt, and due after it
        assert!(
            outbox
                .claim_due_pushes(ISSUER, clock.now(), 10, lease)
                .await
                .unwrap()
                .is_empty(),
            "{name}"
        );
        clock.advance(Duration::from_secs(6));
        let again = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert_eq!(
            again.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["b"],
            "{name}"
        );
        // an instance that does not say what became of it loses it when its lease is over
        assert!(
            other_instance
                .claim_due_pushes(ISSUER, clock.now(), 10, lease)
                .await
                .unwrap()
                .is_empty(),
            "{name}"
        );
        clock.advance(lease + Duration::from_secs(1));
        let taken_over = other_instance
            .claim_due_pushes(ISSUER, clock.now(), 10, lease)
            .await
            .unwrap();
        assert_eq!(taken_over.len(), 1, "{name}");
    }
}

/// What a tracer has kept with a SET is there for its push, on whichever instance.
#[tokio::test]
async fn what_a_tracer_carries_is_kept_with_the_set() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let carried = std::collections::BTreeMap::from([
            (
                "traceparent".to_owned(),
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
            ),
            ("tracestate".to_owned(), "vendor=\"quoted\", other=1".to_owned()),
        ]);
        let traced = SsfOutboxEntry {
            carried: carried.clone(),
            ..entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now())
        };
        outbox.enqueue_if_absent(ISSUER, &traced).await.unwrap();
        outbox
            .enqueue_if_absent(ISSUER, &entry("2", "s", "b", SsfDeliveryMethod::Push, clock.now()))
            .await
            .unwrap();
        let kept = outbox.entries(ISSUER, "s").await.unwrap();
        assert_eq!(kept[0].carried, carried, "{name}");
        assert_eq!(kept[0].generation, 2, "{name}");
        assert!(kept[1].carried.is_empty(), "{name}");
        // and with the SET that is claimed for a push
        let claimed = outbox
            .claim_due_pushes(ISSUER, clock.now(), 10, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(claimed[0].carried, carried, "{name}");
    }
}

#[tokio::test]
async fn outbox_is_looked_at_and_put_right_by_whoever_operates_the_transmitter() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        for (id, jti, delivery) in [
            ("1", "a", SsfDeliveryMethod::Push),
            ("2", "b", SsfDeliveryMethod::Push),
            ("3", "c", SsfDeliveryMethod::Push),
            ("4", "d", SsfDeliveryMethod::Poll),
        ] {
            outbox
                .enqueue_if_absent(ISSUER, &entry(id, "s", jti, delivery, clock.now()))
                .await
                .unwrap();
            clock.advance(Duration::from_millis(10));
        }
        let of_another = entry("9", "s", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(OTHER, &of_another).await.unwrap();
        let given_up = SsfOutboxUpdate::GivenUp {
            cause: SsfDeadLetterCause::AttemptsExhausted,
            reason: "503".to_owned(),
            attempts: 9,
            at: clock.now(),
        };
        for id in ["1", "2"] {
            outbox.update(ISSUER, id, None, &given_up).await.unwrap();
        }
        outbox.update(OTHER, "9", None, &given_up).await.unwrap();

        let counts = outbox.count_by_status(ISSUER, SsfDeliveryMethod::Push).await.unwrap();
        assert_eq!(counts.get(&SsfOutboxStatus::DeadLetter), Some(&2), "{name}");
        assert_eq!(counts.get(&SsfOutboxStatus::Pending), Some(&1), "{name}");
        assert_eq!(counts.get(&SsfOutboxStatus::Delivered), None, "{name}");
        let polled = outbox.count_by_status(ISSUER, SsfDeliveryMethod::Poll).await.unwrap();
        assert_eq!(polled, HashMap::from([(SsfOutboxStatus::Pending, 1)]), "{name}");

        // the oldest first, as many as are asked for
        let dead = outbox
            .find_by_status(ISSUER, SsfDeliveryMethod::Push, SsfOutboxStatus::DeadLetter, 10)
            .await
            .unwrap();
        assert_eq!(
            dead.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["a", "b"],
            "{name}"
        );
        assert_eq!(dead[0].last_error.as_deref(), Some("503"), "{name}");
        let one = outbox
            .find_by_status(ISSUER, SsfDeliveryMethod::Push, SsfOutboxStatus::DeadLetter, 1)
            .await
            .unwrap();
        assert_eq!(one.len(), 1, "{name}");
        assert_eq!(
            outbox
                .find(ISSUER, "1")
                .await
                .unwrap()
                .map(|entry| entry.jti)
                .as_deref(),
            Some("a"),
            "{name}"
        );
        // of this transmitter
        assert!(outbox.find(ISSUER, "9").await.unwrap().is_none(), "{name}");
        assert!(outbox.find(ISSUER, "nothing").await.unwrap().is_none(), "{name}");

        // queued anew: what was given up, and not what waits or is another transmitter's
        let ids = ["1".to_owned(), "3".to_owned(), "9".to_owned()];
        assert_eq!(outbox.requeue(ISSUER, &ids).await.unwrap(), 1, "{name}");
        let again = outbox.find(ISSUER, "1").await.unwrap().unwrap();
        assert_eq!((again.status, again.attempts), (SsfOutboxStatus::Pending, 0), "{name}");
        assert_eq!(
            (again.last_error, again.dead_letter_cause, again.settled_at),
            (None, None, None),
            "{name}"
        );
        assert_eq!(
            outbox.entries(OTHER, "s").await.unwrap()[0].status,
            SsfOutboxStatus::DeadLetter,
            "{name}"
        );
        let due = outbox
            .claim_due_pushes(ISSUER, clock.now(), 10, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(
            due.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["a", "c"],
            "{name}"
        );

        // and removed for good
        let ids = ["2".to_owned(), "9".to_owned(), "nothing".to_owned()];
        assert_eq!(outbox.delete(ISSUER, &ids).await.unwrap(), 1, "{name}");
        assert_eq!(outbox.entries(OTHER, "s").await.unwrap().len(), 1, "{name}");
    }
}

/// The kind of an entry is kept as the Java library keeps it (`SsfOutboxKinds`): `ssf-push` for
/// a SET that is pushed, `ssf-poll` for one that is fetched, also when it goes the way of its
/// stream.
#[tokio::test]
async fn kind_of_an_entry_is_kept_by_the_name_the_java_library_has_for_it() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let pushed = entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now());
        let polled = entry("2", "t", "b", SsfDeliveryMethod::Poll, clock.now());
        for queued in [&pushed, &polled] {
            outbox.enqueue_if_absent(ISSUER, queued).await.unwrap();
        }
        let kinds = || async {
            let sql = format!("SELECT KIND FROM {PREFIX}OUTBOX ORDER BY ID");
            let rows = db.query(&sql, None, &[]).await.unwrap();
            rows.iter().filter_map(|row| row.string(0)).collect::<Vec<_>>()
        };
        assert_eq!(kinds().await, ["ssf-push", "ssf-poll"], "{name}");
        outbox
            .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, clock.now())
            .await
            .unwrap();
        assert_eq!(kinds().await, ["ssf-poll", "ssf-poll"], "{name}");
        // and read by it
        let entries = outbox.entries(ISSUER, "s").await.unwrap();
        assert_eq!(entries[0].delivery, SsfDeliveryMethod::Poll, "{name}");
        assert_eq!(outbox.pending_polls(ISSUER, "s", 10).await.unwrap().len(), 1, "{name}");
        assert_eq!(outbox.pending_polls(ISSUER, "t", 10).await.unwrap().len(), 1, "{name}");
    }
}

#[tokio::test]
async fn what_waits_follows_its_stream() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let updated = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";
        for (id, jti, event_type) in [("1", "a", None), ("2", "b", Some(updated)), ("3", "c", None)] {
            let mut queued = entry(id, "s", jti, SsfDeliveryMethod::Push, clock.now());
            if let Some(event_type) = event_type {
                queued.event_type = event_type.to_owned();
            }
            outbox.enqueue_if_absent(ISSUER, &queued).await.unwrap();
            clock.advance(Duration::from_millis(10));
        }
        let of_another = entry("9", "t", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &of_another).await.unwrap();
        outbox
            .update(ISSUER, "3", None, &SsfOutboxUpdate::Delivered { at: clock.now() })
            .await
            .unwrap();

        // paused: what waits is held, but for the event that says so
        outbox.hold(ISSUER, "s", &[updated], clock.now()).await.unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Held).await, ["a"], "{name}");
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Pending).await, ["b"], "{name}");
        assert_eq!(jtis(&outbox, "t", SsfOutboxStatus::Pending).await, ["a"], "{name}");

        // polled from now on: counted from its first attempt again, also what is held
        let retry = SsfOutboxUpdate::Retry {
            attempts: 2,
            next_attempt_at: clock.now() + Duration::from_secs(60),
            error: "503".to_owned(),
        };
        outbox.update(ISSUER, "2", None, &retry).await.unwrap();
        outbox
            .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, clock.now())
            .await
            .unwrap();
        let entries = outbox.entries(ISSUER, "s").await.unwrap();
        assert!(
            entries[..2]
                .iter()
                .all(|entry| entry.delivery == SsfDeliveryMethod::Poll),
            "{name}"
        );
        assert_eq!((entries[1].attempts, entries[1].next_attempt_at), (0, None), "{name}");
        // what was delivered stays what it was
        assert_eq!(entries[2].delivery, SsfDeliveryMethod::Push, "{name}");

        // enabled again: due again
        outbox.release(ISSUER, "s").await.unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Pending).await, ["a", "b"], "{name}");

        // disabled: nothing is kept for later, but the event that says so and what was settled
        outbox.discard_queued(ISSUER, "s", &[updated]).await.unwrap();
        let entries = outbox.entries(ISSUER, "s").await.unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.jti.as_str()).collect::<Vec<_>>(),
            ["b", "c"],
            "{name}"
        );
        outbox.discard_queued(ISSUER, "s", &[]).await.unwrap();
        assert_eq!(outbox.entries(ISSUER, "s").await.unwrap().len(), 1, "{name}");
        assert_eq!(outbox.entries(ISSUER, "t").await.unwrap().len(), 1, "{name}");
    }
}

/// A database on which something happens right before an entry is claimed, once: what another
/// instance does between the read of what is due and the taking of it.
struct Meanwhile {
    db: Arc<dyn SsfSqlOperations>,
    happens: tokio::sync::Mutex<Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>>,
}

impl Meanwhile {
    fn before_a_claim(
        db: &Arc<dyn SsfSqlOperations>,
        happens: impl Future<Output = ()> + Send + 'static,
    ) -> Arc<dyn SsfSqlOperations> {
        Arc::new(Self {
            db: db.clone(),
            happens: tokio::sync::Mutex::new(Some(Box::pin(happens))),
        })
    }
}

#[async_trait::async_trait]
impl SsfSqlOperations for Meanwhile {
    async fn update(&self, sql: &str, args: &[SsfSqlValue]) -> Result<u64, SsfSqlError> {
        if sql.contains("SET CLAIM_TOKEN = ?") {
            let happens = self.happens.lock().await.take();
            if let Some(happens) = happens {
                happens.await;
            }
        }
        self.db.update(sql, args).await
    }

    async fn query(
        &self,
        sql: &str,
        max_rows: Option<usize>,
        args: &[SsfSqlValue],
    ) -> Result<Vec<SsfSqlRow>, SsfSqlError> {
        self.db.query(sql, max_rows, args).await
    }

    async fn execute(&self, sql: &str) -> Result<(), SsfSqlError> {
        self.db.execute(sql).await
    }

    async fn table_exists(&self, table: &str) -> Result<bool, SsfSqlError> {
        self.db.table_exists(table).await
    }
}

/// After `entryAnotherNodePutOffAfterItWasReadIsNotTakenBeforeItIsDue` of the Java library. The
/// entries that are due are read, and then taken one by one. Between the two another instance
/// may have pushed an entry, failed and put it off: it is not due any more, and taking it would
/// push it again at once, against the backoff or what the receiver asked for with `Retry-After`,
/// and count an attempt early.
#[tokio::test]
async fn entry_another_instance_put_off_after_it_was_read_is_not_taken_before_it_is_due() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let outbox = stores.outbox();
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        let pushed = entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &pushed).await.unwrap();
        // the other instance: takes the entry, fails to push it, and says so
        let (other, now) = (stores.outbox(), clock.now());
        let put_off = Meanwhile::before_a_claim(&db, async move {
            let taken = other.claim_due_pushes(ISSUER, now, 1, lease).await.unwrap();
            assert_eq!(taken.len(), 1);
            let retry = SsfOutboxUpdate::Retry {
                attempts: 1,
                next_attempt_at: now + Duration::from_secs(3600),
                error: "HTTP 503".to_owned(),
            };
            other
                .update(ISSUER, "1", taken[0].claim.as_deref(), &retry)
                .await
                .unwrap();
        });
        let instance = SsfTransmitterSqlStores::new(put_off, PREFIX).unwrap().outbox();
        let taken = instance.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        assert!(taken.is_empty(), "{name}");
        let put_off = outbox.find(ISSUER, "1").await.unwrap().unwrap();
        assert_eq!((put_off.attempts, put_off.claim), (1, None), "{name}");
        clock.advance(Duration::from_secs(59 * 60));
        let early = outbox.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        assert!(early.is_empty(), "{name}");
        clock.advance(Duration::from_secs(60));
        let due = outbox.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        assert_eq!(due.len(), 1, "{name}");
        assert_eq!((due[0].jti.as_str(), due[0].attempts), ("a", 1), "{name}");
    }
}

/// After `holdingLeavesAnEntryToTheTickThatHasItUntilTheClaimHasRunOut` of the Java library. An
/// entry an instance holds is not held with the others when its stream is paused: a push may be
/// under way for it, and what the instance says of it afterwards has to count, or a SET the
/// receiver has would be pushed again when the stream is enabled. One whose instance is gone,
/// its lease run out, is held.
#[tokio::test]
async fn holding_leaves_an_entry_to_the_instance_that_has_it_until_its_lease_ran_out() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        let first = entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &first).await.unwrap();
        let taken = outbox.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        assert_eq!(taken.len(), 1, "{name}");
        clock.advance(Duration::from_millis(10));
        let second = entry("2", "s", "b", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &second).await.unwrap();
        outbox.hold(ISSUER, "s", &[], clock.now()).await.unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Held).await, ["b"], "{name}");
        let held_by_it = outbox.find(ISSUER, "1").await.unwrap().unwrap();
        assert_eq!(
            (held_by_it.status, &held_by_it.claim),
            (SsfOutboxStatus::Pending, &taken[0].claim),
            "{name}"
        );
        // the push went well, and the instance says so
        outbox
            .update(
                ISSUER,
                "1",
                taken[0].claim.as_deref(),
                &SsfOutboxUpdate::Delivered { at: clock.now() },
            )
            .await
            .unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Delivered).await, ["a"], "{name}");
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Held).await, ["b"], "{name}");

        // an instance that is gone: its lease ran out, and the entry is held with the others
        outbox.release(ISSUER, "s").await.unwrap();
        let abandoned = outbox.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        assert_eq!(abandoned.len(), 1, "{name}");
        clock.advance(lease + Duration::from_secs(1));
        outbox.hold(ISSUER, "s", &[], clock.now()).await.unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Held).await, ["b"], "{name}");
        outbox
            .update(
                ISSUER,
                "2",
                abandoned[0].claim.as_deref(),
                &SsfOutboxUpdate::Delivered { at: clock.now() },
            )
            .await
            .unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Held).await, ["b"], "{name}");
    }
}

/// Entries an instance took and did not get to are handed back by it: they are due as before,
/// for anybody. Not those another instance has by now.
#[tokio::test]
async fn entries_an_instance_did_not_get_to_are_handed_back_by_the_instance_that_has_them() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        for (id, jti) in [("1", "a"), ("2", "b")] {
            let queued = entry(id, "s", jti, SsfDeliveryMethod::Push, clock.now());
            outbox.enqueue_if_absent(ISSUER, &queued).await.unwrap();
            clock.advance(Duration::from_millis(10));
        }
        let first = outbox.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        let second = outbox.claim_due_pushes(ISSUER, clock.now(), 1, lease).await.unwrap();
        assert_eq!((first[0].jti.as_str(), second[0].jti.as_str()), ("a", "b"), "{name}");
        let ids = ["1".to_owned(), "2".to_owned(), "nothing".to_owned()];
        // not under the issuer of another transmitter, and not what another has
        let claim = first[0].claim.as_deref().unwrap();
        assert_eq!(outbox.release_claims(OTHER, &ids, claim).await.unwrap(), 0, "{name}");
        assert_eq!(
            outbox.release_claims(ISSUER, &ids, "of nobody").await.unwrap(),
            0,
            "{name}"
        );
        assert_eq!(outbox.release_claims(ISSUER, &ids, claim).await.unwrap(), 1, "{name}");
        assert_eq!(outbox.release_claims(ISSUER, &ids, claim).await.unwrap(), 0, "{name}");
        assert_eq!(outbox.release_claims(ISSUER, &[], claim).await.unwrap(), 0, "{name}");
        let again = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert_eq!(again.len(), 1, "{name}");
        assert_eq!((again[0].jti.as_str(), again[0].attempts), ("a", 0), "{name}");
    }
}

/// After `aStalePushClaimCannotStrandAnEntryOnThePollSide` of the Java library. Another instance
/// changes the stream after the entry was read as one that is due and before it is taken: it is
/// to be fetched then, and who pushes does not hold it.
#[tokio::test]
async fn set_that_went_to_the_poll_while_it_was_taken_to_be_pushed_is_not_held() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let outbox = stores.outbox();
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        let pushed = entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &pushed).await.unwrap();
        let other = stores.outbox();
        let changing = Meanwhile::before_a_claim(&db, async move {
            other
                .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, SystemTime::now())
                .await
                .unwrap();
        });
        let pusher = SsfTransmitterSqlStores::new(changing, PREFIX).unwrap().outbox();
        let taken = pusher.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert!(taken.is_empty(), "{name}");
        let polled = outbox.pending_polls(ISSUER, "s", 10).await.unwrap();
        assert_eq!(polled.len(), 1, "{name}");
        assert_eq!(polled[0].claim, None, "{name}");
        // nobody holds it: it goes back with its stream at once, and is taken to be pushed
        outbox
            .change_delivery(ISSUER, "s", SsfDeliveryMethod::Push, clock.now())
            .await
            .unwrap();
        let taken = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert_eq!(taken.len(), 1, "{name}");
    }
}

/// An instance that took a SET and did not get to it in time: another has it by now, and what
/// the first says of it afterwards would undo what the other does.
#[tokio::test]
async fn instance_whose_lease_ran_out_says_nothing_of_a_set_another_instance_has_by_now() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let (outbox, other_instance) = (stores.outbox(), stores.outbox());
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        let pushed = entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &pushed).await.unwrap();
        let slow = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert!(slow[0].claim.is_some(), "{name}");
        clock.advance(lease + Duration::from_secs(1));
        let fast = other_instance
            .claim_due_pushes(ISSUER, clock.now(), 10, lease)
            .await
            .unwrap();
        assert_eq!(fast.len(), 1, "{name}");
        assert_ne!(fast[0].claim, slow[0].claim, "{name}");
        for update in [
            SsfOutboxUpdate::GivenUp {
                cause: SsfDeadLetterCause::AttemptsExhausted,
                reason: "down".to_owned(),
                attempts: 9,
                at: clock.now(),
            },
            SsfOutboxUpdate::Retry {
                attempts: 3,
                next_attempt_at: clock.now() + Duration::from_secs(600),
                error: "down".to_owned(),
            },
            SsfOutboxUpdate::Held,
            SsfOutboxUpdate::Delivered { at: clock.now() },
        ] {
            outbox
                .update(ISSUER, "1", slow[0].claim.as_deref(), &update)
                .await
                .unwrap();
            // and a claim nobody has
            outbox.update(ISSUER, "1", Some("made-up"), &update).await.unwrap();
        }
        let entry = &outbox.entries(ISSUER, "s").await.unwrap()[0];
        assert_eq!(
            (entry.status, entry.attempts, entry.last_error.as_deref(), &entry.claim),
            (SsfOutboxStatus::Pending, 0, None, &fast[0].claim),
            "{name}"
        );
        // the one that has it says what became of it, and it is nobody's then
        other_instance
            .update(
                ISSUER,
                "1",
                fast[0].claim.as_deref(),
                &SsfOutboxUpdate::Delivered { at: clock.now() },
            )
            .await
            .unwrap();
        let entry = &outbox.entries(ISSUER, "s").await.unwrap()[0];
        assert_eq!(
            (entry.status, &entry.claim),
            (SsfOutboxStatus::Delivered, &None),
            "{name}"
        );
    }
}

/// After `entryATickHoldsKeepsItsKindWhenItsStreamChangesUntilTheClaimHasRunOut` and
/// `entryATickHoldsIsHandedOverAndIsNotThatTicksAnyMore` of the Java library.
#[tokio::test]
async fn entry_an_instance_holds_keeps_its_delivery_when_its_stream_changes_and_is_handed_over_by_that_instance() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let lease = Duration::from_secs(30);
        let pushed = entry("1", "s", "a", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &pushed).await.unwrap();
        let held = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert_eq!(held.len(), 1, "{name}");
        let later = entry("2", "s", "b", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(ISSUER, &later).await.unwrap();
        // its stream changes: a push may be under way, so it stays with the instance that has
        // it, and what that instance says of it counts
        outbox
            .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, clock.now())
            .await
            .unwrap();
        assert_eq!(
            outbox
                .pending_polls(ISSUER, "s", 10)
                .await
                .unwrap()
                .iter()
                .map(|entry| entry.jti.as_str())
                .collect::<Vec<_>>(),
            ["b"],
            "{name}"
        );
        outbox
            .update(
                ISSUER,
                "1",
                held[0].claim.as_deref(),
                &SsfOutboxUpdate::Retry {
                    attempts: 1,
                    next_attempt_at: clock.now(),
                    error: "down".to_owned(),
                },
            )
            .await
            .unwrap();
        assert_eq!(outbox.entries(ISSUER, "s").await.unwrap()[0].attempts, 1, "{name}");
        // one whose instance is gone, its claim run out, goes with the others
        let held = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert_eq!(held.len(), 1, "{name}");
        clock.advance(lease + Duration::from_secs(1));
        outbox
            .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, clock.now())
            .await
            .unwrap();
        assert_eq!(outbox.count_pending_polls(ISSUER, "s").await.unwrap(), 2, "{name}");
        // back, taken again, and handed over by the instance that has it
        outbox.delete(ISSUER, &["2".to_owned()]).await.unwrap();
        outbox
            .change_delivery(ISSUER, "s", SsfDeliveryMethod::Push, clock.now())
            .await
            .unwrap();
        let held = outbox.claim_due_pushes(ISSUER, clock.now(), 10, lease).await.unwrap();
        assert_eq!(held.len(), 1, "{name}");
        outbox.hand_over(ISSUER, "s", SsfDeliveryMethod::Poll).await.unwrap();
        // what the instance says of it afterwards changes nothing
        for update in [
            SsfOutboxUpdate::Retry {
                attempts: 0,
                next_attempt_at: clock.now() + Duration::from_secs(5),
                error: "handed over".to_owned(),
            },
            SsfOutboxUpdate::Held,
            SsfOutboxUpdate::GivenUp {
                cause: SsfDeadLetterCause::Orphaned,
                reason: "orphaned".to_owned(),
                attempts: 0,
                at: clock.now(),
            },
            SsfOutboxUpdate::Delivered { at: clock.now() },
        ] {
            outbox.update(ISSUER, "1", None, &update).await.unwrap();
        }
        let polled = outbox.pending_polls(ISSUER, "s", 10).await.unwrap();
        assert_eq!(polled.len(), 1, "{name}");
        // as it was when it was handed over: what the push before said of it
        assert_eq!(
            (polled[0].next_attempt_at, polled[0].last_error.as_deref()),
            (None, Some("down")),
            "{name}"
        );
        assert_eq!(outbox.count_pending_polls(ISSUER, "s").await.unwrap(), 1, "{name}");
        assert!(
            outbox
                .claim_due_pushes(ISSUER, clock.now(), 10, lease)
                .await
                .unwrap()
                .is_empty(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn what_waited_too_long_is_given_up_and_what_was_settled_long_ago_is_forgotten() {
    for (name, db) in databases().await.databases {
        let outbox = stores(&db).await.outbox();
        let clock = TestClock::new();
        let settings = SsfOutboxSettings {
            pending_max_age: Duration::from_secs(600),
            delivered_retention: Duration::from_secs(60),
            dead_letter_retention: Duration::from_secs(3600),
            // what is fetched waits and is kept for longer
            poll: easyssf_transmitter::SsfPollOutboxSettings {
                pending_max_age: Duration::from_secs(6000),
                delivered_retention: Duration::from_secs(6000),
                dead_letter_retention: Duration::from_secs(36000),
            },
            ..SsfOutboxSettings::default()
        };
        for (id, jti) in [("7", "fetched"), ("8", "to-fetch")] {
            let queued = entry(id, "polled", jti, SsfDeliveryMethod::Poll, clock.now());
            outbox.enqueue_if_absent(ISSUER, &queued).await.unwrap();
        }
        let fetched = ["fetched".to_owned()];
        assert_eq!(
            outbox
                .acknowledge(ISSUER, "polled", &fetched, clock.now())
                .await
                .unwrap(),
            1,
            "{name}"
        );
        for (id, jti) in [("1", "delivered"), ("2", "waits")] {
            let queued = entry(id, "s", jti, SsfDeliveryMethod::Push, clock.now());
            outbox.enqueue_if_absent(ISSUER, &queued).await.unwrap();
        }
        let of_another = entry("9", "s", "waits", SsfDeliveryMethod::Push, clock.now());
        outbox.enqueue_if_absent(OTHER, &of_another).await.unwrap();
        outbox
            .update(ISSUER, "1", None, &SsfOutboxUpdate::Delivered { at: clock.now() })
            .await
            .unwrap();

        outbox.tidy(ISSUER, &settings, clock.now()).await.unwrap();
        assert_eq!(outbox.entries(ISSUER, "s").await.unwrap().len(), 2, "{name}");

        // delivered more than a minute ago: forgotten
        clock.advance(Duration::from_secs(61));
        outbox.tidy(ISSUER, &settings, clock.now()).await.unwrap();
        assert_eq!(jtis(&outbox, "s", SsfOutboxStatus::Pending).await, ["waits"], "{name}");
        assert_eq!(outbox.entries(ISSUER, "s").await.unwrap().len(), 1, "{name}");

        // waited more than ten minutes: given up, and kept for whoever operates the transmitter
        clock.advance(Duration::from_secs(600));
        outbox.tidy(ISSUER, &settings, clock.now()).await.unwrap();
        let given_up = &outbox.entries(ISSUER, "s").await.unwrap()[0];
        assert_eq!(given_up.status, SsfOutboxStatus::DeadLetter, "{name}");
        assert_eq!(
            given_up.dead_letter_cause,
            Some(SsfDeadLetterCause::PendingMaxAge),
            "{name}"
        );
        // of this transmitter only
        assert_eq!(
            outbox.entries(OTHER, "s").await.unwrap()[0].status,
            SsfOutboxStatus::Pending,
            "{name}"
        );

        clock.advance(Duration::from_secs(3601));
        outbox.tidy(ISSUER, &settings, clock.now()).await.unwrap();
        assert!(outbox.entries(ISSUER, "s").await.unwrap().is_empty(), "{name}");
        // all the while what is fetched was kept, by the times of its own
        assert_eq!(
            jtis(&outbox, "polled", SsfOutboxStatus::Delivered).await,
            ["fetched"],
            "{name}"
        );
        assert_eq!(
            jtis(&outbox, "polled", SsfOutboxStatus::Pending).await,
            ["to-fetch"],
            "{name}"
        );
        clock.advance(Duration::from_secs(2000));
        outbox.tidy(ISSUER, &settings, clock.now()).await.unwrap();
        let polled = outbox.entries(ISSUER, "polled").await.unwrap();
        assert_eq!(polled.len(), 1, "{name}");
        assert_eq!(
            (polled[0].jti.as_str(), polled[0].dead_letter_cause),
            ("to-fetch", Some(SsfDeadLetterCause::PendingMaxAge)),
            "{name}"
        );
    }
}

// ---- the lock

#[tokio::test]
async fn lock_is_one_instances_at_a_time_and_free_again_after_its_lease() {
    use easyssf_transmitter::SsfTransmitterLock;
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let clock = TestClock::new();
        let (lock, other_instance) = (
            stores.lock().with_clock(clock.clock()),
            stores.lock().with_clock(clock.clock()),
        );
        let lease = Duration::from_secs(30);
        assert!(
            lock.try_acquire("easyssf-streams:tx", "a", lease).await.unwrap(),
            "{name}"
        );
        // the same holder may take a lock again that it has
        assert!(
            lock.try_acquire("easyssf-streams:tx", "a", lease).await.unwrap(),
            "{name}"
        );
        assert!(
            !other_instance
                .try_acquire("easyssf-streams:tx", "b", lease)
                .await
                .unwrap(),
            "{name}"
        );
        // a name in another case is another lock
        assert!(
            other_instance
                .try_acquire("easyssf-streams:TX", "b", lease)
                .await
                .unwrap(),
            "{name}"
        );
        // given back by its holder only
        other_instance.release("easyssf-streams:tx", "b").await.unwrap();
        assert!(
            !other_instance
                .try_acquire("easyssf-streams:tx", "b", lease)
                .await
                .unwrap(),
            "{name}"
        );
        lock.release("easyssf-streams:tx", "a").await.unwrap();
        assert!(
            other_instance
                .try_acquire("easyssf-streams:tx", "b", lease)
                .await
                .unwrap(),
            "{name}"
        );
        // an instance that went away lets the others go on when its lease is over
        clock.advance(Duration::from_secs(29));
        assert!(
            !lock.try_acquire("easyssf-streams:tx", "a", lease).await.unwrap(),
            "{name}"
        );
        clock.advance(Duration::from_secs(2));
        assert!(
            lock.try_acquire("easyssf-streams:tx", "a", lease).await.unwrap(),
            "{name}"
        );
        assert!(lock.try_acquire("", "a", lease).await.is_err(), "{name}");
    }
}

/// Two instances of an application on the same tables: a receiver has one stream, whichever of
/// them it asks, also when it asks both at the same moment.
#[tokio::test]
async fn receiver_has_one_stream_whichever_instance_it_asks() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let clock = TestClock::new();
        let receiver = Accepting::default();
        let instances = [
            transmitter(&stores, &receiver, &clock),
            transmitter(&stores, &receiver, &clock),
        ];
        let request = SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll());
        let (one, other) = tokio::join!(
            instances[0].create_stream("acme", &request),
            instances[1].create_stream("acme", &request)
        );
        assert_eq!(one.is_ok() as usize + other.is_ok() as usize, 1, "{name}");
        assert_eq!(instances[0].event_streams().await.unwrap().len(), 1, "{name}");
        // and each sees what the other did
        let stream = one.or(other).unwrap();
        instances[1].delete_stream("acme", stream.stream_id()).await.unwrap();
        assert!(instances[0].event_streams().await.unwrap().is_empty(), "{name}");
    }
}

// ---- registrations of receivers

#[tokio::test]
async fn client_is_one_receiver_of_a_transmitter() {
    for (name, db) in databases().await.databases {
        let registrations = stores(&db).await.receiver_registrations();
        let acme = SsfReceiverRegistration::builder("acme")
            .client_id("client-1")
            .events(&["CaepSessionRevoked"])
            .unwrap()
            .push_endpoint_patterns(&["https://rx.example/ssf/*"])
            .unwrap()
            // a receiver of the drafts stays one over a restart
            .profile(easyssf_core::SsfProfile::SseCaep);
        registrations.save(ISSUER, acme.clone()).await.unwrap();
        // another receiver of the transmitter cannot be the same client
        let taken = SsfReceiverRegistration::builder("other").client_id("client-1");
        let error = registrations.save(ISSUER, taken.clone()).await.unwrap_err();
        assert!(error.to_string().contains("client-1"), "{name} {error}");
        assert!(
            registrations.find_by_name(ISSUER, "other").await.unwrap().is_none(),
            "{name}"
        );
        assert!(registrations.save("", acme.clone()).await.is_err(), "{name}");
        // nor become it
        registrations
            .save(ISSUER, SsfReceiverRegistration::builder("other"))
            .await
            .unwrap();
        assert!(registrations.save(ISSUER, taken.clone()).await.is_err(), "{name}");

        // the same receiver again replaces it, and another transmitter has receivers of its own
        registrations
            .save(ISSUER, acme.clone().description("Acme"))
            .await
            .unwrap();
        registrations.save(OTHER, taken).await.unwrap();
        let found = registrations
            .find_by_client_id(ISSUER, "client-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found, acme.clone().description("Acme"), "{name}");
        assert_eq!(
            registrations.find_by_name(ISSUER, "acme").await.unwrap(),
            Some(found),
            "{name}"
        );
        // a name in another case is another receiver, and so is a client
        assert!(
            registrations.find_by_name(ISSUER, "Acme").await.unwrap().is_none(),
            "{name}"
        );
        assert!(
            registrations
                .find_by_client_id(ISSUER, "Client-1")
                .await
                .unwrap()
                .is_none(),
            "{name}"
        );
        // several receivers that are no client at all
        registrations
            .save(ISSUER, SsfReceiverRegistration::builder("third"))
            .await
            .unwrap();
        let all = registrations.find_all(ISSUER).await.unwrap();
        assert_eq!(
            all.iter().map(|known| known.name()).collect::<Vec<_>>(),
            ["acme", "other", "third"],
            "{name}"
        );

        assert!(registrations.delete(ISSUER, "acme").await.unwrap(), "{name}");
        assert!(!registrations.delete(ISSUER, "acme").await.unwrap(), "{name}");
        assert!(
            registrations
                .find_by_client_id(ISSUER, "client-1")
                .await
                .unwrap()
                .is_none(),
            "{name}"
        );
        assert_eq!(registrations.find_all(OTHER).await.unwrap().len(), 1, "{name}");
    }
}

// ---- a transmitter on the stores

/// A receiver that accepts every push and counts them.
#[derive(Clone, Default)]
struct Accepting(Arc<Mutex<Vec<String>>>);

#[async_trait::async_trait]
impl SsfHttpClient for Accepting {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.0.lock().unwrap().push(request.body.unwrap_or_default());
        Ok(SsfHttpResponse::new(202, String::new()))
    }
}

/// A receiver that answers a push with the statuses it is given, in order, and accepts after.
#[derive(Clone, Default)]
struct Answering {
    answers: Arc<Mutex<Vec<u16>>>,
    pushed: Arc<Mutex<usize>>,
}

#[async_trait::async_trait]
impl SsfHttpClient for Answering {
    async fn execute(&self, _request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        *self.pushed.lock().unwrap() += 1;
        let mut answers = self.answers.lock().unwrap();
        let answer = if answers.is_empty() { 202 } else { answers.remove(0) };
        Ok(SsfHttpResponse::new(answer, String::new()))
    }
}

fn transmitter(
    stores: &SsfTransmitterSqlStores,
    receiver: &(impl SsfHttpClient + Clone + 'static),
    clock: &TestClock,
) -> SsfTransmitter {
    let settings = SsfTransmitterSettings {
        default_subjects: SsfDefaultSubjects::None,
        clock: clock.clock(),
        ..SsfTransmitterSettings::new(ISSUER)
    };
    stores
        .apply(SsfTransmitter::builder(settings, JwtSsfSetSigner::generate()))
        .http_client(receiver.clone())
        .build()
        .unwrap()
}

/// After a push that failed the other SETs of the stream are left for the next look, and that
/// look has them: the instance that took them hands them back, and does not keep them from
/// everybody, itself included, until its lease has run out (`releaseClaims` of the Java
/// library).
#[tokio::test]
async fn sets_that_are_left_after_a_failed_push_are_there_for_the_next_look() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let clock = TestClock::new();
        let receiver = Answering::default();
        receiver.answers.lock().unwrap().push(503);
        let alice = subjects::iss_sub("https://idp.example", "alice");
        let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
        let transmitter = transmitter(&stores, &receiver, &clock);
        let push = SsfStreamRequest::builder()
            .delivery(SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap()).unwrap());
        let stream = transmitter.create_stream("pushed", &push).await.unwrap();
        let stream_id = stream.stream_id().unwrap();
        transmitter
            .add_subject("pushed", Some(stream_id), &alice)
            .await
            .unwrap();
        for _ in 0..3 {
            let published = transmitter
                .publish(&revoked, &SsfSubject::from(Some(&alice)))
                .await
                .unwrap();
            assert_eq!(published.len(), 1, "{name}");
            clock.advance(Duration::from_millis(10));
        }
        // the receiver is down: tried once, and the others are left
        let summary = transmitter.drain_now().await;
        assert_eq!((summary.retried, summary.delivered), (1, 0), "{name}");
        assert_eq!(*receiver.pushed.lock().unwrap(), 1, "{name}");
        let entries = transmitter.outbox_entries(stream_id).await.unwrap();
        assert!(entries.iter().all(|entry| entry.claim.is_none()), "{name}");
        // the next look, long before a lease has run out
        clock.advance(Duration::from_secs(2));
        assert_eq!(transmitter.drain_now().await.delivered, 3, "{name}");
        assert_eq!(*receiver.pushed.lock().unwrap(), 4, "{name}");
    }
}

/// What the stores are for: an application that stops and starts again has its streams, the
/// subjects its receivers follow, the SETs that were not delivered and what it knows of its
/// receivers.
#[tokio::test]
async fn transmitter_that_starts_again_has_its_streams_subjects_and_sets() {
    for (name, db) in databases().await.databases {
        let stores = stores(&db).await;
        let clock = TestClock::new();
        let receiver = Accepting::default();
        let alice = subjects::iss_sub("https://idp.example", "alice");
        let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();

        let registration = SsfReceiverRegistration::builder("acme")
            .audience(&["https://rx.example"])
            .events(&["CaepSessionRevoked"])
            .unwrap();
        stores
            .receiver_registrations()
            .save(ISSUER, registration)
            .await
            .unwrap();

        let before = transmitter(&stores, &receiver, &clock);
        let polled = before
            .create_stream("acme", &SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll()))
            .await
            .unwrap();
        // what the registration says, read from the database
        assert_eq!(polled.audience(), ["https://rx.example"], "{name}");
        assert_eq!(polled.events_supported(), [event_types::CAEP_SESSION_REVOKED], "{name}");
        let push = SsfStreamRequest::builder().delivery(
            SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap())
                .unwrap()
                .with_authorization_header(Some("Bearer push-secret")),
        );
        let pushed = before.create_stream("pushed", &push).await.unwrap();
        for (receiver, stream) in [("acme", &polled), ("pushed", &pushed)] {
            before.add_subject(receiver, stream.stream_id(), &alice).await.unwrap();
        }
        // a second stream of a receiver is refused, as with the stores in memory
        assert!(before.create_stream("acme", &push).await.is_err(), "{name}");
        let published = before.publish(&revoked, &SsfSubject::from(Some(&alice))).await.unwrap();
        assert_eq!(published.len(), 2, "{name}");
        // paused, with what waits for it held
        let paused_id = polled.stream_id().unwrap();
        before
            .set_stream_status(paused_id, SsfStreamState::Paused, Some("maintenance"))
            .await
            .unwrap();
        drop(before);

        // the application starts again: another transmitter, with another key, on the same tables
        let after = transmitter(&stores, &receiver, &clock);
        let streams = after.event_streams().await.unwrap();
        assert_eq!(streams.len(), 2, "{name}");
        let paused = after.event_stream(paused_id).await.unwrap().unwrap();
        assert_eq!(paused.state(), SsfStreamState::Paused, "{name}");
        assert_eq!(paused.status().reason.as_deref(), Some("maintenance"), "{name}");
        // the SET that was not pushed is pushed, to where its stream points
        let summary = after.drain_now().await;
        assert_eq!(summary.delivered, 1, "{name}");
        assert_eq!(receiver.0.lock().unwrap().len(), 1, "{name}");
        assert_eq!(after.drain_now().await.delivered, 0, "{name}");
        // the receiver still follows alice, and nobody else
        after
            .set_stream_status(paused_id, SsfStreamState::Enabled, None)
            .await
            .unwrap();
        let bob = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "bob")));
        assert!(after.publish(&revoked, &bob).await.unwrap().is_empty(), "{name}");
        assert_eq!(
            after
                .publish(&revoked, &SsfSubject::from(Some(&alice)))
                .await
                .unwrap()
                .len(),
            2,
            "{name}"
        );
        // what waited for the paused stream is fetched, with the event that told of the pause
        // and the one that tells it is over
        let answer = after.poll("acme", paused_id, &Map::new()).await.unwrap();
        assert_eq!(answer["sets"].as_object().unwrap().len(), 4, "{name}");

        // deleted with what waits for it and its subjects
        after.delete_stream("acme", Some(paused_id)).await.unwrap();
        assert!(after.outbox_entries(paused_id).await.unwrap().is_empty(), "{name}");
        let noted = stores
            .stream_subjects()
            .streams_with_any(ISSUER, std::slice::from_ref(&alice))
            .await
            .unwrap();
        assert_eq!(noted.len(), 1, "{name}");
    }
}
