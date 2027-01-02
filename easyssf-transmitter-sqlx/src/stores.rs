//! The stores of the transmitter on database tables.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use easyssf_core::sql::{
    SsfSqlError, SsfSqlKeys, SsfSqlMigrationStep, SsfSqlOperations, SsfSqlRow, SsfSqlScripts, SsfSqlValue,
};
use easyssf_core::stream::{SsfStreamConfiguration, SsfStreamRequest, SsfStreamState, SsfStreamStatus};
use easyssf_core::{BoxError, SsfDeliveryMethod};
use easyssf_transmitter::{
    SsfDeadLetterCause, SsfEventStream, SsfOutboxEntry, SsfOutboxSettings, SsfOutboxStatus, SsfOutboxStore,
    SsfOutboxUpdate, SsfReceiverRegistration, SsfReceiverRegistrationStore, SsfStreamStore, SsfStreamSubjectStore,
    SsfTransmitterBuilder, SsfTransmitterLock, subject_key,
};
use serde_json::{Map, Value, json};

use crate::schema::SsfTransmitterSqlSchema;

/// What a row is looked up by, see [`SsfSqlKeys`].
fn key(parts: &[&str]) -> String {
    SsfSqlKeys::of(parts)
}

fn millis(time: SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => since.as_millis() as i64,
        Err(before) => -(before.duration().as_millis() as i64),
    }
}

fn time_of_millis(millis: i64) -> SystemTime {
    if millis >= 0 {
        SystemTime::UNIX_EPOCH + Duration::from_millis(millis as u64)
    } else {
        SystemTime::UNIX_EPOCH - Duration::from_millis(millis.unsigned_abs())
    }
}

/// The text of a column the schema bounds, without what PostgreSQL keeps in no text column.
fn bounded(text: &str, max_chars: usize) -> String {
    text.chars().filter(|c| *c != '\0').take(max_chars).collect()
}

fn object(text: Option<String>) -> Option<Map<String, Value>> {
    match serde_json::from_str(&text?).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

fn unreadable(table: &str, what: &str) -> BoxError {
    format!("A row of {table} cannot be read: {what}").into()
}

/// The stores of a transmitter on one database, under one table prefix: what
/// [`apply`](Self::apply) gives a transmitter in place of its stores in memory.
#[derive(Clone)]
pub struct SsfTransmitterSqlStores {
    db: Arc<dyn SsfSqlOperations>,
    table_prefix: String,
}

impl SsfTransmitterSqlStores {
    /// The stores on the tables with the given prefix, `EASYSSF_` by default
    /// ([`SsfSqlScripts::DEFAULT_TABLE_PREFIX`]). Nothing is read or changed yet.
    ///
    /// # Errors
    ///
    /// If the prefix is not letters, digits, `_` and `.`.
    pub fn new(db: impl SsfSqlOperations, table_prefix: &str) -> Result<Self, SsfSqlError> {
        let prefix = SsfSqlScripts::valid_prefix(table_prefix).map_err(|e| SsfSqlError::failed("", e, None))?;
        Ok(Self {
            db: Arc::new(db),
            table_prefix: prefix.to_owned(),
        })
    }

    /// Creates the tables or brings them to the schema of this release, see
    /// [`SsfTransmitterSqlSchema::migrate`].
    ///
    /// # Errors
    ///
    /// If a migration fails or one that was started has not finished.
    pub async fn migrate(&self) -> Result<Vec<SsfSqlMigrationStep>, SsfSqlError> {
        SsfTransmitterSqlSchema::migrate(self.db.clone(), &self.table_prefix).await
    }

    /// Why the tables are not the ones of this release, `None` if they are, see
    /// [`SsfTransmitterSqlSchema::mismatch`].
    ///
    /// # Errors
    ///
    /// If the version table cannot be read.
    pub async fn mismatch(&self) -> Result<Option<String>, SsfSqlError> {
        SsfTransmitterSqlSchema::mismatch(self.db.clone(), &self.table_prefix).await
    }

    /// The store of the streams.
    pub fn streams(&self) -> SqlSsfStreamStore {
        SqlSsfStreamStore {
            db: self.db.clone(),
            table: SsfTransmitterSqlSchema::table(&self.table_prefix, "STREAM"),
        }
    }

    /// The store of the subjects of the streams.
    pub fn stream_subjects(&self) -> SqlSsfStreamSubjectStore {
        SqlSsfStreamSubjectStore {
            db: self.db.clone(),
            table: SsfTransmitterSqlSchema::table(&self.table_prefix, "STREAM_SUBJECT"),
        }
    }

    /// The outbox.
    pub fn outbox(&self) -> SqlSsfOutboxStore {
        SqlSsfOutboxStore {
            db: self.db.clone(),
            table: SsfTransmitterSqlSchema::table(&self.table_prefix, "OUTBOX"),
        }
    }

    /// The store of the registrations of receivers. Give it to what authenticates the receivers
    /// as well.
    pub fn receiver_registrations(&self) -> SqlSsfReceiverRegistrationStore {
        SqlSsfReceiverRegistrationStore {
            db: self.db.clone(),
            table: SsfTransmitterSqlSchema::table(&self.table_prefix, "RECEIVER"),
        }
    }

    /// The lock the instances that share the tables change their streams under.
    pub fn lock(&self) -> SqlSsfTransmitterLock {
        SqlSsfTransmitterLock {
            db: self.db.clone(),
            table: SsfTransmitterSqlSchema::table(&self.table_prefix, "LOCK"),
            clock: easyssf_core::system_clock(),
        }
    }

    /// Gives a transmitter these stores in place of its stores in memory, and the lock of the
    /// database in place of the one of its process.
    pub fn apply(&self, builder: SsfTransmitterBuilder) -> SsfTransmitterBuilder {
        builder
            .lock(self.lock())
            .stream_store(self.streams())
            .stream_subject_store(self.stream_subjects())
            .outbox_store(self.outbox())
            .receiver_registration_store(self.receiver_registrations())
    }
}

// ---- the lock

/// [`SsfTransmitterLock`] on a database table: a row with a holder and a lease, which one of the
/// instances that ask at the same moment gets.
#[derive(Clone)]
pub struct SqlSsfTransmitterLock {
    db: Arc<dyn SsfSqlOperations>,
    table: String,
    clock: easyssf_core::Clock,
}

impl SqlSsfTransmitterLock {
    /// The lock with another clock, for tests of a lease.
    pub fn with_clock(mut self, clock: easyssf_core::Clock) -> Self {
        self.clock = clock;
        self
    }
}

#[async_trait]
impl SsfTransmitterLock for SqlSsfTransmitterLock {
    async fn try_acquire(&self, name: &str, holder: &str, lease: Duration) -> Result<bool, BoxError> {
        if name.trim().is_empty() || holder.trim().is_empty() || lease.is_zero() {
            return Err("A lock has a name, a holder and a lease".into());
        }
        let now = millis((self.clock)());
        let until = now.saturating_add(lease.as_millis().min(i64::MAX as u128) as i64);
        let name_key = key(&[name]);
        // free, run out, or the holder's own: one statement, which only one instance wins
        let acquire = format!(
            "UPDATE {} SET HOLDER = ?, LOCKED_UNTIL = ? WHERE NAME_KEY = ? AND (HOLDER = ? OR LOCKED_UNTIL <= ?)",
            self.table
        );
        let args = [
            holder.into(),
            until.into(),
            name_key.as_str().into(),
            holder.into(),
            now.into(),
        ];
        if self.db.update(&acquire, &args).await? == 1 {
            return Ok(true);
        }
        // nobody ever had it
        let insert = format!(
            "INSERT INTO {} (NAME_KEY, NAME, HOLDER, LOCKED_UNTIL) VALUES (?, ?, ?, ?)",
            self.table
        );
        let args = [name_key.into(), bounded(name, 2048).into(), holder.into(), until.into()];
        match self.db.update(&insert, &args).await {
            Ok(inserted) => Ok(inserted == 1),
            // another instance was faster
            Err(error) if error.is_duplicate_key() => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn release(&self, name: &str, holder: &str) -> Result<(), BoxError> {
        // run out from now on, for the holder that still has it
        let sql = format!(
            "UPDATE {} SET LOCKED_UNTIL = 0 WHERE NAME_KEY = ? AND HOLDER = ?",
            self.table
        );
        self.db.update(&sql, &[key(&[name]).into(), holder.into()]).await?;
        Ok(())
    }
}

// ---- streams

/// [`SsfStreamStore`] on a database table. A time of a stream is kept in seconds, as the schema
/// has it: streams are read in the order they were created in to the second, and by their
/// identifier within one.
#[derive(Clone)]
pub struct SqlSsfStreamStore {
    db: Arc<dyn SsfSqlOperations>,
    table: String,
}

const STREAM_COLUMNS: &str = "RECEIVER, STATUS, STATUS_REASON, CONFIGURATION, REQUEST, ATTRIBUTES, CREATED_AT, UPDATED_AT, \
                              GENERATION, LAST_ACTIVITY_AT";

fn seconds(time: SystemTime) -> i64 {
    millis(time).div_euclid(1000)
}

fn time_of_seconds(seconds: i64) -> SystemTime {
    time_of_millis(seconds.saturating_mul(1000))
}

/// What a receiver supplied, from the members it was kept as: the ones the specification does
/// not define among them, which a request that is read from a peer does not take.
fn request_of(claims: &Map<String, Value>) -> SsfStreamRequest {
    let mut request = SsfStreamRequest::from(claims);
    if let Some(mut delivery) = request.requested_delivery().cloned() {
        let members = claims.get("delivery").and_then(Value::as_object);
        for (name, value) in members.into_iter().flatten() {
            // refused for a member of the specification, which was read already
            if let Ok(with) = delivery.clone().with_property(name, value.clone()) {
                delivery = with;
            }
        }
        request = request.delivery(delivery);
    }
    for (name, value) in claims {
        if let Ok(with) = request.clone().property(name, value.clone()) {
            request = with;
        }
    }
    request
}

impl SqlSsfStreamStore {
    fn stream(&self, row: &SsfSqlRow) -> Result<SsfEventStream, BoxError> {
        let unreadable = |what: &str| unreadable(&self.table, what);
        let receiver = row.string(0).ok_or_else(|| unreadable("RECEIVER"))?;
        let configuration = object(row.string(3)).ok_or_else(|| unreadable("CONFIGURATION"))?;
        let request = object(row.string(4)).ok_or_else(|| unreadable("REQUEST"))?;
        let configuration = SsfStreamConfiguration::new(configuration);
        let stream_id = configuration.stream_id().ok_or_else(|| unreadable("CONFIGURATION"))?;
        let state = row
            .string(1)
            .as_deref()
            .and_then(SsfStreamState::from_status)
            .ok_or_else(|| unreadable("STATUS"))?;
        let status = SsfStreamStatus::of(stream_id, state, row.string(2).as_deref());
        let attributes = object(row.string(5)).unwrap_or_default();
        let verification_requested_at = attributes
            .get("verification_requested_at")
            .and_then(Value::as_i64)
            .map(time_of_seconds);
        let created_at = time_of_seconds(row.i64(6).unwrap_or_default());
        Ok(SsfEventStream::of(
            &receiver,
            configuration,
            request_of(&request),
            status,
            row.i64(8).unwrap_or_default().max(0) as u64,
            created_at,
            time_of_seconds(row.i64(7).unwrap_or_default()),
            verification_requested_at,
        )
        // a stream nobody was seen for yet counts from when it was created
        .with_last_activity_at(row.i64(9).map_or(created_at, time_of_seconds)))
    }
}

#[async_trait]
impl SsfStreamStore for SqlSsfStreamStore {
    async fn find(&self, issuer: &str, stream_id: &str) -> Result<Option<SsfEventStream>, BoxError> {
        let sql = format!(
            "SELECT {STREAM_COLUMNS} FROM {} WHERE ISSUER_KEY = ? AND STREAM_ID = ?",
            self.table
        );
        let rows = self
            .db
            .query(&sql, Some(1), &[key(&[issuer]).into(), stream_id.into()])
            .await?;
        // the identifier as it is: the column may compare text whatever its case
        match rows.first().map(|row| self.stream(row)).transpose()? {
            Some(stream) if stream.stream_id() == stream_id => Ok(Some(stream)),
            _ => Ok(None),
        }
    }

    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfEventStream>, BoxError> {
        let sql = format!(
            "SELECT {STREAM_COLUMNS} FROM {} WHERE ISSUER_KEY = ? ORDER BY CREATED_AT, STREAM_ID",
            self.table
        );
        let rows = self.db.query(&sql, None, &[key(&[issuer]).into()]).await?;
        rows.iter().map(|row| self.stream(row)).collect()
    }

    async fn save(&self, issuer: &str, stream: &SsfEventStream) -> Result<(), BoxError> {
        let status = stream.status();
        let attributes = match stream.verification_requested_at() {
            Some(at) => SsfSqlValue::Str(json!({ "verification_requested_at": seconds(at) }).to_string()),
            None => SsfSqlValue::Null,
        };
        let changed = [
            key(&[stream.receiver()]).into(),
            bounded(stream.receiver(), 1024).into(),
            stream.state().value().into(),
            status.reason.as_deref().map(|reason| bounded(reason, 2048)).into(),
            Value::Object(stream.configuration().claims().clone())
                .to_string()
                .into(),
            Value::Object(stream.request().claims()).to_string().into(),
            attributes,
            seconds(stream.updated_at()).into(),
            (stream.generation() as i64).into(),
        ];
        let identified = [key(&[issuer]).into(), SsfSqlValue::from(stream.stream_id())];
        let update = format!(
            "UPDATE {} SET RECEIVER_KEY = ?, RECEIVER = ?, STATUS = ?, STATUS_REASON = ?, CONFIGURATION = ?, \
             REQUEST = ?, ATTRIBUTES = ?, UPDATED_AT = ?, GENERATION = ? WHERE ISSUER_KEY = ? AND STREAM_ID = ?",
            self.table
        );
        let args: Vec<SsfSqlValue> = changed.iter().chain(&identified).cloned().collect();
        if self.db.update(&update, &args).await? > 0 {
            return Ok(());
        }
        let insert = format!(
            "INSERT INTO {} (RECEIVER_KEY, RECEIVER, STATUS, STATUS_REASON, CONFIGURATION, REQUEST, ATTRIBUTES, \
             UPDATED_AT, GENERATION, ISSUER_KEY, STREAM_ID, ISSUER, CREATED_AT, LAST_ACTIVITY_AT) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            self.table
        );
        let mut args = args;
        args.push(bounded(issuer, 2048).into());
        args.push(seconds(stream.created_at()).into());
        args.push(seconds(stream.last_activity_at()).into());
        match self.db.update(&insert, &args).await {
            Ok(_) => Ok(()),
            // created by another instance in this moment: the stream as this one has it
            Err(error) if error.is_duplicate_key() => {
                let args: Vec<SsfSqlValue> = changed.iter().chain(&identified).cloned().collect();
                self.db.update(&update, &args).await?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn touch(&self, issuer: &str, stream_id: &str, at: SystemTime) -> Result<(), BoxError> {
        // one column, and nothing else of the stream: somebody may be changing it
        let sql = format!(
            "UPDATE {} SET LAST_ACTIVITY_AT = ? WHERE ISSUER_KEY = ? AND STREAM_ID = ?",
            self.table
        );
        let args = [seconds(at).into(), key(&[issuer]).into(), stream_id.into()];
        self.db.update(&sql, &args).await?;
        Ok(())
    }

    async fn delete(&self, issuer: &str, stream_id: &str) -> Result<bool, BoxError> {
        let sql = format!("DELETE FROM {} WHERE ISSUER_KEY = ? AND STREAM_ID = ?", self.table);
        Ok(self.db.update(&sql, &[key(&[issuer]).into(), stream_id.into()]).await? > 0)
    }
}

// ---- subjects of the streams

/// [`SsfStreamSubjectStore`] on a database table. A subject is looked up by the SHA-256 of its
/// members in the order of their names, so two subject identifiers are the same whatever the
/// order they were written in.
#[derive(Clone)]
pub struct SqlSsfStreamSubjectStore {
    db: Arc<dyn SsfSqlOperations>,
    table: String,
}

impl SqlSsfStreamSubjectStore {
    /// What the transmitter notes a subject as. Whether that means followed or left out is the
    /// transmitter's to say, by its `default_subjects`.
    const KIND: &'static str = "NOTED";
    /// How many subjects one statement asks for; databases limit the parameters of a statement.
    const BATCH: usize = 100;
}

#[async_trait]
impl SsfStreamSubjectStore for SqlSsfStreamSubjectStore {
    async fn register(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError> {
        let canonical = subject_key(subject);
        let sql = format!(
            "INSERT INTO {} (ISSUER_KEY, SUBJECT_KEY, STREAM_ID, KIND, SUBJECT) VALUES (?, ?, ?, ?, ?)",
            self.table
        );
        let args = [
            key(&[issuer]).into(),
            key(&[&canonical]).into(),
            stream_id.into(),
            Self::KIND.into(),
            canonical.as_str().into(),
        ];
        match self.db.update(&sql, &args).await {
            Ok(_) => Ok(()),
            // noted already
            Err(error) if error.is_duplicate_key() => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn unregister(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError> {
        let sql = format!(
            "DELETE FROM {} WHERE ISSUER_KEY = ? AND SUBJECT_KEY = ? AND STREAM_ID = ?",
            self.table
        );
        let args = [
            key(&[issuer]).into(),
            key(&[&subject_key(subject)]).into(),
            stream_id.into(),
        ];
        self.db.update(&sql, &args).await?;
        Ok(())
    }

    async fn clear(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError> {
        let sql = format!("DELETE FROM {} WHERE ISSUER_KEY = ? AND STREAM_ID = ?", self.table);
        self.db.update(&sql, &[key(&[issuer]).into(), stream_id.into()]).await?;
        Ok(())
    }

    async fn streams_with_any(
        &self,
        issuer: &str,
        subjects: &[Map<String, Value>],
    ) -> Result<HashSet<String>, BoxError> {
        let keys: Vec<String> = subjects.iter().map(|subject| key(&[&subject_key(subject)])).collect();
        let mut streams = HashSet::new();
        for batch in keys.chunks(Self::BATCH) {
            let sql = format!(
                "SELECT STREAM_ID FROM {} WHERE ISSUER_KEY = ? AND SUBJECT_KEY IN ({})",
                self.table,
                vec!["?"; batch.len()].join(", ")
            );
            let mut args: Vec<SsfSqlValue> = vec![key(&[issuer]).into()];
            args.extend(batch.iter().map(|key| SsfSqlValue::from(key.as_str())));
            for row in self.db.query(&sql, None, &args).await? {
                streams.extend(row.string(0));
            }
        }
        Ok(streams)
    }
}

// ---- outbox

/// [`SsfOutboxStore`] on a database table. A SET that is due to be pushed is handed to one of the
/// instances that share the table: whoever asks claims it for a while, and gives it back with
/// what became of the push, or by not doing so in time.
#[derive(Clone)]
pub struct SqlSsfOutboxStore {
    db: Arc<dyn SsfSqlOperations>,
    table: String,
}

const OUTBOX_COLUMNS: &str = "ID, KIND, OWNER_NAME, CORRELATION_ID, ENTRY_TYPE, STATUS, PAYLOAD, METADATA, ATTEMPTS, \
                              NEXT_ATTEMPT_AT, LAST_ERROR, DEAD_LETTER_CAUSE, CREATED_AT, SETTLED_AT, CLAIM_TOKEN";

/// The statuses of a SET that still waits.
const WAITS: &str = "('PENDING', 'HELD')";

/// The kind of an entry, as `SsfOutboxKinds` of the Java library names it.
fn kind(delivery: SsfDeliveryMethod) -> &'static str {
    match delivery {
        SsfDeliveryMethod::Push => "ssf-push",
        SsfDeliveryMethod::Poll => "ssf-poll",
    }
}

impl SqlSsfOutboxStore {
    /// What is kept with a SET next to its columns, as the Java library has it: the generation
    /// of its stream, and what a tracer wants carried to its push.
    fn metadata(entry: &SsfOutboxEntry) -> String {
        let mut metadata = json!({ "generation": entry.generation });
        if !entry.carried.is_empty() {
            metadata["trace"] = json!(entry.carried);
        }
        metadata.to_string()
    }

    fn entry(&self, row: &SsfSqlRow) -> Result<SsfOutboxEntry, BoxError> {
        let unreadable = |what: &str| unreadable(&self.table, what);
        let text = |index: usize, what: &str| row.string(index).ok_or_else(|| unreadable(what));
        let delivery = match text(1, "KIND")?.as_str() {
            "ssf-push" => SsfDeliveryMethod::Push,
            "ssf-poll" => SsfDeliveryMethod::Poll,
            _ => return Err(unreadable("KIND")),
        };
        let status = SsfOutboxStatus::from_value(&text(5, "STATUS")?).ok_or_else(|| unreadable("STATUS"))?;
        let metadata = object(row.string(7)).unwrap_or_default();
        let generation = metadata.get("generation").and_then(Value::as_u64).unwrap_or_default();
        // what a tracer had kept with the SET, by the name the Java library keeps it with
        let carried = metadata
            .get("trace")
            .and_then(Value::as_object)
            .map(|trace| {
                trace
                    .iter()
                    .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        Ok(SsfOutboxEntry {
            id: text(0, "ID")?,
            stream_id: text(2, "OWNER_NAME")?,
            delivery,
            jti: text(3, "CORRELATION_ID")?,
            event_type: text(4, "ENTRY_TYPE")?,
            set: text(6, "PAYLOAD")?,
            status,
            attempts: row.i64(8).unwrap_or_default().max(0) as u32,
            // zero for at once
            next_attempt_at: row.i64(9).filter(|at| *at > 0).map(time_of_millis),
            last_error: row.string(10),
            dead_letter_cause: row.string(11).as_deref().and_then(SsfDeadLetterCause::from_value),
            generation,
            carried,
            claim: row.string(14),
            queued_at: time_of_millis(row.i64(12).unwrap_or_default()),
            settled_at: row.i64(13).map(time_of_millis),
        })
    }

    /// What waits for a stream under another delivery method goes the way of the stream; what
    /// somebody holds at `held_at` is left, if a time is given.
    async fn move_to(
        &self,
        issuer: &str,
        stream_id: &str,
        delivery: SsfDeliveryMethod,
        held_at: Option<SystemTime>,
    ) -> Result<(), BoxError> {
        let free = match held_at {
            Some(_) => " AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)",
            None => "",
        };
        let sql = format!(
            "UPDATE {} SET KIND = ?, ATTEMPTS = 0, NEXT_ATTEMPT_AT = 0, CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL \
             WHERE ISSUER_KEY = ? AND OWNER_KEY = ? AND KIND <> ? AND STATUS IN {WAITS}{free}",
            self.table
        );
        let mut args: Vec<SsfSqlValue> = vec![
            kind(delivery).into(),
            key(&[issuer]).into(),
            key(&[stream_id]).into(),
            kind(delivery).into(),
        ];
        if let Some(now) = held_at {
            args.push(millis(now).into());
        }
        self.db.update(&sql, &args).await?;
        Ok(())
    }

    async fn select(
        &self,
        condition: &str,
        limit: Option<usize>,
        args: &[SsfSqlValue],
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        let sql = format!(
            "SELECT {OUTBOX_COLUMNS} FROM {} WHERE {condition} ORDER BY CREATED_AT, ID",
            self.table
        );
        let rows = self.db.query(&sql, limit, args).await?;
        rows.iter().map(|row| self.entry(row)).collect()
    }

    /// What tells the SETs of a stream apart: looked up by, in place of the `jti`.
    fn dedup_key(issuer: &str, stream_id: &str, jti: &str) -> String {
        key(&[issuer, stream_id, jti])
    }

    /// The condition for the entries of a stream that wait, but for the given event types, and
    /// its arguments.
    fn waiting_but(statuses: &str, issuer: &str, stream_id: &str, except: &[&str]) -> (String, Vec<SsfSqlValue>) {
        let mut condition = format!("ISSUER_KEY = ? AND OWNER_KEY = ? AND STATUS IN {statuses}");
        let mut args: Vec<SsfSqlValue> = vec![key(&[issuer]).into(), key(&[stream_id]).into()];
        if !except.is_empty() {
            condition.push_str(&format!(
                " AND ENTRY_TYPE NOT IN ({})",
                vec!["?"; except.len()].join(", ")
            ));
            args.extend(except.iter().map(|event_type| SsfSqlValue::from(*event_type)));
        }
        (condition, args)
    }
}

#[async_trait]
impl SsfOutboxStore for SqlSsfOutboxStore {
    async fn enqueue_if_absent(&self, issuer: &str, entry: &SsfOutboxEntry) -> Result<bool, BoxError> {
        let sql = format!(
            "INSERT INTO {} (ID, KIND, ISSUER_KEY, ISSUER, OWNER_KEY, OWNER_NAME, DEDUP_KEY, CORRELATION_ID, \
             ENTRY_TYPE, STATUS, PAYLOAD, METADATA, ATTEMPTS, NEXT_ATTEMPT_AT, CREATED_AT) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            self.table
        );
        let args = [
            entry.id.as_str().into(),
            kind(entry.delivery).into(),
            key(&[issuer]).into(),
            bounded(issuer, 2048).into(),
            key(&[&entry.stream_id]).into(),
            entry.stream_id.as_str().into(),
            Self::dedup_key(issuer, &entry.stream_id, &entry.jti).into(),
            entry.jti.as_str().into(),
            entry.event_type.as_str().into(),
            entry.status.value().into(),
            entry.set.as_str().into(),
            Self::metadata(entry).into(),
            i64::from(entry.attempts).into(),
            entry.next_attempt_at.map_or(0, millis).into(),
            millis(entry.queued_at).into(),
        ];
        match self.db.update(&sql, &args).await {
            Ok(_) => Ok(true),
            // the stream has a SET with that jti
            Err(error) if error.is_duplicate_key() => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn has(&self, issuer: &str, stream_id: &str, jti: &str) -> Result<bool, BoxError> {
        let sql = format!("SELECT ID FROM {} WHERE DEDUP_KEY = ?", self.table);
        let args = [Self::dedup_key(issuer, stream_id, jti).into()];
        Ok(!self.db.query(&sql, Some(1), &args).await?.is_empty())
    }

    async fn entries(&self, issuer: &str, stream_id: &str) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        let args = [key(&[issuer]).into(), key(&[stream_id]).into()];
        self.select("ISSUER_KEY = ? AND OWNER_KEY = ?", None, &args).await
    }

    async fn acknowledge(
        &self,
        issuer: &str,
        stream_id: &str,
        jtis: &[String],
        now: SystemTime,
    ) -> Result<usize, BoxError> {
        let sql = format!(
            "UPDATE {} SET STATUS = 'DELIVERED', SETTLED_AT = ?, CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL \
             WHERE DEDUP_KEY = ? AND KIND = 'ssf-poll' AND STATUS IN {WAITS}",
            self.table
        );
        let mut settled = 0;
        for jti in jtis.iter().collect::<HashSet<_>>() {
            let args = [millis(now).into(), Self::dedup_key(issuer, stream_id, jti).into()];
            settled += self.db.update(&sql, &args).await? as usize;
        }
        Ok(settled)
    }

    async fn reject(
        &self,
        issuer: &str,
        stream_id: &str,
        reasons: &HashMap<String, String>,
        now: SystemTime,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        let sql = format!(
            "UPDATE {} SET STATUS = 'DEAD_LETTER', DEAD_LETTER_CAUSE = ?, LAST_ERROR = ?, SETTLED_AT = ?, \
             CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL WHERE DEDUP_KEY = ? AND KIND = 'ssf-poll' AND STATUS IN {WAITS}",
            self.table
        );
        let mut refused = Vec::new();
        for (jti, reason) in reasons {
            let dedup_key = Self::dedup_key(issuer, stream_id, jti);
            let args = [
                SsfDeadLetterCause::ReceiverError.value().into(),
                bounded(reason, 2048).into(),
                millis(now).into(),
                dedup_key.as_str().into(),
            ];
            if self.db.update(&sql, &args).await? > 0 {
                refused.extend(self.select("DEDUP_KEY = ?", Some(1), &[dedup_key.into()]).await?);
            }
        }
        Ok(refused)
    }

    async fn pending_polls(
        &self,
        issuer: &str,
        stream_id: &str,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        let args = [key(&[issuer]).into(), key(&[stream_id]).into()];
        self.select(
            "KIND = 'ssf-poll' AND ISSUER_KEY = ? AND OWNER_KEY = ? AND STATUS = 'PENDING'",
            Some(limit),
            &args,
        )
        .await
    }

    async fn count_pending_polls(&self, issuer: &str, stream_id: &str) -> Result<usize, BoxError> {
        let sql = format!(
            "SELECT COUNT(*) FROM {} WHERE KIND = 'ssf-poll' AND ISSUER_KEY = ? AND OWNER_KEY = ? AND STATUS = 'PENDING'",
            self.table
        );
        let args = [key(&[issuer]).into(), key(&[stream_id]).into()];
        let rows = self.db.query(&sql, Some(1), &args).await?;
        Ok(rows.first().and_then(|row| row.i64(0)).unwrap_or_default().max(0) as usize)
    }

    async fn claim_due_pushes(
        &self,
        issuer: &str,
        now: SystemTime,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        let now = millis(now);
        // what nobody has, or had for longer than it said it would
        let free = "(CLAIMED_UNTIL IS NULL OR CLAIMED_UNTIL <= ?)";
        let due = format!(
            "SELECT ID FROM {} WHERE KIND = 'ssf-push' AND ISSUER_KEY = ? AND STATUS = 'PENDING' AND NEXT_ATTEMPT_AT <= ? \
             AND {free} ORDER BY CREATED_AT, ID",
            self.table
        );
        let args = [key(&[issuer]).into(), now.into(), now.into()];
        let candidates = self.db.query(&due, Some(limit), &args).await?;
        // one at a time, each only if it is still free: another instance asks at the same time.
        // And only if it is still to be pushed: it may have gone the way of its stream since it
        // was read, and who pushes would hold an entry that is to be fetched, which nothing
        // moves while it is held. And only if it is still due: another instance may have pushed
        // it, failed and put it off, and it would be pushed again at once, whatever the backoff
        // or the `Retry-After` of the receiver says, and an attempt counted early
        let claim = format!(
            "UPDATE {} SET CLAIM_TOKEN = ?, CLAIMED_UNTIL = ? WHERE ID = ? AND KIND = 'ssf-push' AND STATUS = 'PENDING' \
             AND NEXT_ATTEMPT_AT <= ? AND {free}",
            self.table
        );
        let token = uuid::Uuid::new_v4().to_string();
        let until = now.saturating_add(lease.as_millis().min(i64::MAX as u128) as i64);
        let mut claimed = false;
        for id in candidates.iter().filter_map(|row| row.string(0)) {
            let args = [token.as_str().into(), until.into(), id.into(), now.into(), now.into()];
            claimed |= self.db.update(&claim, &args).await? > 0;
        }
        if !claimed {
            return Ok(Vec::new());
        }
        self.select("CLAIM_TOKEN = ?", None, &[token.into()]).await
    }

    async fn update(
        &self,
        _issuer: &str,
        id: &str,
        claim: Option<&str>,
        update: &SsfOutboxUpdate,
    ) -> Result<(), BoxError> {
        // given back with it, and only an entry that still waits to be pushed: one that is polled
        // by now is not the pusher's any more
        let (set, mut args): (&str, Vec<SsfSqlValue>) = match update {
            SsfOutboxUpdate::Delivered { at } => (
                "STATUS = 'DELIVERED', SETTLED_AT = ?, LAST_ERROR = NULL",
                vec![millis(*at).into()],
            ),
            SsfOutboxUpdate::GivenUp {
                cause,
                reason,
                attempts,
                at,
            } => (
                "STATUS = 'DEAD_LETTER', DEAD_LETTER_CAUSE = ?, LAST_ERROR = ?, ATTEMPTS = ?, SETTLED_AT = ?",
                vec![
                    cause.value().into(),
                    bounded(reason, 2048).into(),
                    i64::from(*attempts).into(),
                    millis(*at).into(),
                ],
            ),
            SsfOutboxUpdate::Held => ("STATUS = 'HELD'", Vec::new()),
            SsfOutboxUpdate::Retry {
                attempts,
                next_attempt_at,
                error,
            } => (
                "ATTEMPTS = ?, NEXT_ATTEMPT_AT = ?, LAST_ERROR = ?",
                vec![
                    i64::from(*attempts).into(),
                    millis(*next_attempt_at).into(),
                    bounded(error, 2048).into(),
                ],
            ),
        };
        // and only one that is still held by the claim it was taken with, where one is told
        let held = match claim {
            Some(_) => " AND CLAIM_TOKEN = ?",
            None => "",
        };
        let sql = format!(
            "UPDATE {} SET {set}, CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL WHERE ID = ? AND KIND = 'ssf-push' AND STATUS IN \
             {WAITS}{held}",
            self.table
        );
        args.push(id.into());
        if let Some(claim) = claim {
            args.push(claim.into());
        }
        self.db.update(&sql, &args).await?;
        Ok(())
    }

    async fn release_claims(&self, issuer: &str, ids: &[String], claim: &str) -> Result<usize, BoxError> {
        let mut released = 0;
        for batch in ids.chunks(100) {
            let sql = format!(
                "UPDATE {} SET CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL WHERE ISSUER_KEY = ? AND CLAIM_TOKEN = ? AND \
                 ID IN ({})",
                self.table,
                vec!["?"; batch.len()].join(", ")
            );
            let mut args: Vec<SsfSqlValue> = vec![key(&[issuer]).into(), claim.into()];
            args.extend(batch.iter().map(|id| SsfSqlValue::from(id.as_str())));
            released += self.db.update(&sql, &args).await? as usize;
        }
        Ok(released)
    }

    async fn delete(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError> {
        let mut deleted = 0;
        for batch in ids.chunks(100) {
            // of this transmitter: an entry of another one is left alone
            let sql = format!(
                "DELETE FROM {} WHERE ISSUER_KEY = ? AND ID IN ({})",
                self.table,
                vec!["?"; batch.len()].join(", ")
            );
            let mut args: Vec<SsfSqlValue> = vec![key(&[issuer]).into()];
            args.extend(batch.iter().map(|id| SsfSqlValue::from(id.as_str())));
            deleted += self.db.update(&sql, &args).await? as usize;
        }
        Ok(deleted)
    }

    async fn find(&self, issuer: &str, id: &str) -> Result<Option<SsfOutboxEntry>, BoxError> {
        let args = [key(&[issuer]).into(), id.into()];
        let found = self.select("ISSUER_KEY = ? AND ID = ?", Some(1), &args).await?;
        // the identifier as it is: the column may compare text whatever its case
        Ok(found.into_iter().find(|entry| entry.id == id))
    }

    async fn count_by_status(
        &self,
        issuer: &str,
        delivery: SsfDeliveryMethod,
    ) -> Result<HashMap<SsfOutboxStatus, usize>, BoxError> {
        let sql = format!(
            "SELECT STATUS, COUNT(*) FROM {} WHERE KIND = ? AND ISSUER_KEY = ? GROUP BY STATUS",
            self.table
        );
        let args = [kind(delivery).into(), key(&[issuer]).into()];
        let mut counts = HashMap::new();
        for row in self.db.query(&sql, None, &args).await? {
            if let Some(status) = row.string(0).as_deref().and_then(SsfOutboxStatus::from_value) {
                counts.insert(status, row.i64(1).unwrap_or_default().max(0) as usize);
            }
        }
        Ok(counts)
    }

    async fn find_by_status(
        &self,
        issuer: &str,
        delivery: SsfDeliveryMethod,
        status: SsfOutboxStatus,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        let args = [kind(delivery).into(), key(&[issuer]).into(), status.value().into()];
        self.select("KIND = ? AND ISSUER_KEY = ? AND STATUS = ?", Some(limit), &args)
            .await
    }

    async fn requeue(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError> {
        let mut queued = 0;
        for batch in ids.chunks(100) {
            let sql = format!(
                "UPDATE {} SET STATUS = 'PENDING', ATTEMPTS = 0, NEXT_ATTEMPT_AT = 0, LAST_ERROR = NULL, \
                 DEAD_LETTER_CAUSE = NULL, SETTLED_AT = NULL, CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL \
                 WHERE ISSUER_KEY = ? AND STATUS IN ('DELIVERED', 'DEAD_LETTER') AND ID IN ({})",
                self.table,
                vec!["?"; batch.len()].join(", ")
            );
            let mut args: Vec<SsfSqlValue> = vec![key(&[issuer]).into()];
            args.extend(batch.iter().map(|id| SsfSqlValue::from(id.as_str())));
            queued += self.db.update(&sql, &args).await? as usize;
        }
        Ok(queued)
    }

    async fn hold(&self, issuer: &str, stream_id: &str, except: &[&str], now: SystemTime) -> Result<(), BoxError> {
        let (condition, mut args) = Self::waiting_but("('PENDING')", issuer, stream_id, except);
        // and what nobody has: a push may be under way for what somebody took
        let sql = format!(
            "UPDATE {} SET STATUS = 'HELD', CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL WHERE {condition} AND \
             (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)",
            self.table
        );
        args.push(millis(now).into());
        self.db.update(&sql, &args).await?;
        Ok(())
    }

    async fn release(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError> {
        let sql = format!(
            "UPDATE {} SET STATUS = 'PENDING' WHERE ISSUER_KEY = ? AND OWNER_KEY = ? AND STATUS = 'HELD'",
            self.table
        );
        self.db
            .update(&sql, &[key(&[issuer]).into(), key(&[stream_id]).into()])
            .await?;
        Ok(())
    }

    async fn discard_queued(&self, issuer: &str, stream_id: &str, except: &[&str]) -> Result<(), BoxError> {
        let (condition, args) = Self::waiting_but(WAITS, issuer, stream_id, except);
        let sql = format!("DELETE FROM {} WHERE {condition}", self.table);
        self.db.update(&sql, &args).await?;
        Ok(())
    }

    async fn change_delivery(
        &self,
        issuer: &str,
        stream_id: &str,
        delivery: SsfDeliveryMethod,
        now: SystemTime,
    ) -> Result<(), BoxError> {
        self.move_to(issuer, stream_id, delivery, Some(now)).await
    }

    async fn hand_over(&self, issuer: &str, stream_id: &str, delivery: SsfDeliveryMethod) -> Result<(), BoxError> {
        self.move_to(issuer, stream_id, delivery, None).await
    }

    async fn tidy(&self, issuer: &str, settings: &SsfOutboxSettings, now: SystemTime) -> Result<(), BoxError> {
        let now = millis(now);
        let before = |age: Duration| now.saturating_sub(age.as_millis().min(i64::MAX as u128) as i64);
        let issuer_key = key(&[issuer]);
        let give_up = format!(
            "UPDATE {} SET STATUS = 'DEAD_LETTER', DEAD_LETTER_CAUSE = ?, SETTLED_AT = ?, CLAIM_TOKEN = NULL, \
             CLAIMED_UNTIL = NULL WHERE ISSUER_KEY = ? AND KIND = ? AND STATUS IN {WAITS} AND CREATED_AT < ?",
            self.table
        );
        let forget = format!(
            "DELETE FROM {} WHERE ISSUER_KEY = ? AND KIND = ? AND STATUS = ? AND SETTLED_AT < ?",
            self.table
        );
        // what is fetched waits and is kept for another time than what is pushed
        for delivery in [SsfDeliveryMethod::Push, SsfDeliveryMethod::Poll] {
            let (pending_max_age, delivered_retention, dead_letter_retention) = settings.retention(delivery);
            let args = [
                SsfDeadLetterCause::PendingMaxAge.value().into(),
                now.into(),
                issuer_key.as_str().into(),
                kind(delivery).into(),
                before(pending_max_age).into(),
            ];
            self.db.update(&give_up, &args).await?;
            for (status, retention) in [
                (SsfOutboxStatus::Delivered, delivered_retention),
                (SsfOutboxStatus::DeadLetter, dead_letter_retention),
            ] {
                let args = [
                    issuer_key.as_str().into(),
                    kind(delivery).into(),
                    status.value().into(),
                    before(retention).into(),
                ];
                self.db.update(&forget, &args).await?;
            }
        }
        Ok(())
    }
}

// ---- registrations of receivers

/// [`SsfReceiverRegistrationStore`] on a database table: a registration is kept as JSON, and a
/// client is one receiver of a transmitter, which the table makes sure of.
#[derive(Clone)]
pub struct SqlSsfReceiverRegistrationStore {
    db: Arc<dyn SsfSqlOperations>,
    table: String,
}

impl SqlSsfReceiverRegistrationStore {
    fn registration(&self, row: &SsfSqlRow) -> Result<SsfReceiverRegistration, BoxError> {
        // one that cannot be read limits nothing: an error, and not a receiver without limits
        object(row.string(0))
            .as_ref()
            .and_then(SsfReceiverRegistration::from_claims)
            .ok_or_else(|| unreadable(&self.table, "REGISTRATION"))
    }

    async fn select(&self, condition: &str, args: &[SsfSqlValue]) -> Result<Vec<SsfReceiverRegistration>, BoxError> {
        let sql = format!(
            "SELECT REGISTRATION FROM {} WHERE {condition} ORDER BY NAME",
            self.table
        );
        let rows = self.db.query(&sql, None, args).await?;
        rows.iter().map(|row| self.registration(row)).collect()
    }
}

#[async_trait]
impl SsfReceiverRegistrationStore for SqlSsfReceiverRegistrationStore {
    async fn find_by_name(&self, issuer: &str, name: &str) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        let args = [key(&[issuer]).into(), key(&[name]).into()];
        Ok(self
            .select("ISSUER_KEY = ? AND NAME_KEY = ?", &args)
            .await?
            .into_iter()
            .next())
    }

    async fn find_by_client_id(
        &self,
        issuer: &str,
        client_id: &str,
    ) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        let args = [key(&[issuer]).into(), key(&[client_id]).into()];
        Ok(self
            .select("ISSUER_KEY = ? AND CLIENT_KEY = ?", &args)
            .await?
            .into_iter()
            .next())
    }

    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfReceiverRegistration>, BoxError> {
        self.select("ISSUER_KEY = ?", &[key(&[issuer]).into()]).await
    }

    async fn save(&self, issuer: &str, registration: SsfReceiverRegistration) -> Result<(), BoxError> {
        if issuer.trim().is_empty() {
            return Err("issuer must not be empty".into());
        }
        let taken = |client_id: &str| -> BoxError {
            format!("The client {client_id} is a receiver of the transmitter already").into()
        };
        let client_key: SsfSqlValue = registration
            .registered_client_id()
            .map(|client_id| key(&[client_id]))
            .into();
        let json = Value::Object(registration.claims()).to_string();
        let identified = [key(&[issuer]).into(), key(&[registration.name()]).into()];
        let update = format!(
            "UPDATE {} SET CLIENT_KEY = ?, REGISTRATION = ? WHERE ISSUER_KEY = ? AND NAME_KEY = ?",
            self.table
        );
        let mut args = vec![client_key.clone(), json.as_str().into()];
        args.extend(identified.iter().cloned());
        let updated = match self.db.update(&update, &args).await {
            Ok(updated) => updated,
            // the client of another receiver
            Err(error) if error.is_duplicate_key() => {
                return Err(taken(registration.registered_client_id().unwrap_or_default()));
            }
            Err(error) => return Err(error.into()),
        };
        if updated > 0 {
            return Ok(());
        }
        let insert = format!(
            "INSERT INTO {} (CLIENT_KEY, REGISTRATION, ISSUER_KEY, NAME_KEY, ISSUER, NAME) VALUES (?, ?, ?, ?, ?, ?)",
            self.table
        );
        args.push(bounded(issuer, 2048).into());
        args.push(bounded(registration.name(), 1024).into());
        match self.db.update(&insert, &args).await {
            Ok(_) => Ok(()),
            Err(error) if error.is_duplicate_key() => {
                // of that name by now, saved by another instance in this moment, or the client
                // of another receiver
                match self.find_by_name(issuer, registration.name()).await? {
                    Some(_) => Box::pin(self.save(issuer, registration)).await,
                    None => Err(taken(registration.registered_client_id().unwrap_or_default())),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn delete(&self, issuer: &str, name: &str) -> Result<bool, BoxError> {
        let sql = format!("DELETE FROM {} WHERE ISSUER_KEY = ? AND NAME_KEY = ?", self.table);
        Ok(self
            .db
            .update(&sql, &[key(&[issuer]).into(), key(&[name]).into()])
            .await?
            > 0)
    }
}
