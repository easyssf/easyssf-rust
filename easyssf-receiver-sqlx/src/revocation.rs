//! The revocation store on a database table.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use easyssf_receiver::revocation::{SsfTokenClaims, SsfTokenRevocationStore};
use easyssf_receiver::{BoxError, Clock, system_clock};
use sha2::{Digest, Sha256};

use crate::cleanup::SsfExpiringStore;
use crate::schema::SsfSqlSchema;
use easyssf_core::sql::{SsfSqlError, SsfSqlOperations, SsfSqlValue};

fn millis(time: SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => since.as_millis() as i64,
        Err(before) => -(before.duration().as_millis() as i64),
    }
}

fn from_millis(millis: i64) -> SystemTime {
    if millis >= 0 {
        SystemTime::UNIX_EPOCH + Duration::from_millis(millis as u64)
    } else {
        SystemTime::UNIX_EPOCH - Duration::from_millis(millis.unsigned_abs())
    }
}

/// [`SsfTokenRevocationStore`] that keeps revocations in a database table, so that all instances
/// of a resource server reject the access tokens of a revoked session or subject, whichever
/// instance received the event. Sessions and subjects are keyed by the issuer of their tokens.
/// An issuer or an id a column cannot keep, one longer than 255 characters for instance, is kept
/// as its SHA-256, so that it is revoked like any other; the column `KIND` says which of the two
/// a row holds that way.
///
/// Checking an access token takes one query on the primary key of the table. Revocations are
/// removed after the time to live: the store deletes them when it is written to, and
/// [`purge_expired`](SsfExpiringStore::purge_expired) does so on demand.
pub struct SqlSsfTokenRevocationStore {
    db: Arc<dyn SsfSqlOperations>,
    table_prefix: String,
    table: String,
    ttl: Duration,
    clock: Clock,
}

/// What the table keeps for an issuer or an id: the text itself, or its SHA-256 where a column
/// cannot keep the text, as it is longer than 255 characters or holds U+0000, which PostgreSQL
/// takes in no text column. A revocation that could not be written would not take effect, and
/// its SET would be delivered again for good. Neither the id of a session nor a subject has a
/// length limit (OpenID Connect Core 1.0, section 2, limits a `sub` to 255 ASCII characters,
/// other identifiers of a subject are not limited).
///
/// The Java library measures and hashes the text as UTF-16, and so does this: the applications
/// of both find each other's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    /// The text, or the SHA-256 in hexadecimal digits.
    text: String,
    /// Whether it is the SHA-256.
    hashed: bool,
}

impl Kept {
    /// The length of the columns `ISSUER` and `ID`, in UTF-16 code units.
    const MAX_LENGTH: usize = 255;

    fn of(value: &str) -> Self {
        if value.encode_utf16().count() <= Self::MAX_LENGTH && !value.contains('\0') {
            return Self {
                text: value.to_owned(),
                hashed: false,
            };
        }
        // the UTF-16 code units, two bytes each, the high one first
        let units: Vec<u8> = value.encode_utf16().flat_map(u16::to_be_bytes).collect();
        Self {
            text: Sha256::digest(&units)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            hashed: true,
        }
    }
}

impl SqlSsfTokenRevocationStore {
    const SESSION: &'static str = "SESSION";
    const SUBJECT: &'static str = "SUBJECT";

    /// The kind of a row, which also says what the row keeps as a SHA-256, see [`Kept`]:
    /// `SESSION`, `SESSION/ID`, `SESSION/ISS` or `SESSION/ISS+ID`. A row with text as it is and
    /// one with a SHA-256 are of different kinds that way, so that no text is taken for the
    /// SHA-256 of another one, whatever it looks like, and the rows of earlier releases, which
    /// kept all text as it is, are found as before.
    fn kind(kind: &str, issuer: &Kept, id: &Kept) -> String {
        match (issuer.hashed, id.hashed) {
            (true, true) => format!("{kind}/ISS+ID"),
            (true, false) => format!("{kind}/ISS"),
            (false, true) => format!("{kind}/ID"),
            (false, false) => kind.to_owned(),
        }
    }

    /// A store on the table with the given prefix that remembers a revocation for `ttl`, at
    /// least the maximum access token lifetime.
    ///
    /// # Panics
    ///
    /// If `ttl` is zero.
    pub fn new(db: impl SsfSqlOperations, table_prefix: &str, ttl: Duration) -> Self {
        assert!(!ttl.is_zero(), "ttl must be positive");
        Self {
            db: Arc::new(db),
            table_prefix: table_prefix.to_owned(),
            table: SsfSqlSchema::revocation_table(table_prefix),
            ttl,
            clock: system_clock(),
        }
    }

    /// The name of the table.
    pub fn table(&self) -> &str {
        &self.table
    }

    /// The clock of the store.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Makes sure the table exists and tells an identifier from one that differs in case or
    /// accents, see [`SsfSqlSchema::prepare_table`].
    pub async fn prepare_table(&self, create: bool, hint: Option<&str>) -> Result<(), SsfSqlError> {
        SsfSqlSchema::prepare_table(
            &*self.db,
            &self.table,
            &SsfSqlSchema::create_revocation_table(&self.table_prefix),
            &[],
            create,
            hint,
        )
        .await
    }

    /// How often a revocation is tried when other instances change the same row.
    const MAX_ATTEMPTS: usize = 10;

    async fn revoke(&self, kind: &str, issuer: &str, id: &str, revoked_at: SystemTime) -> Result<(), BoxError> {
        if issuer.trim().is_empty() || id.trim().is_empty() {
            return Err("issuer and id must not be empty".into());
        }
        let (issuer, id) = (Kept::of(issuer), Kept::of(id));
        let kind = Self::kind(kind, &issuer, &id);
        let (kind, issuer, id) = (kind.as_str(), issuer.text.as_str(), id.text.as_str());
        let now = (self.clock)();
        self.purge_expired().await?;
        let expires_at = millis(now + self.ttl);
        let revoked_at = millis(revoked_at);
        let insert = format!(
            "INSERT INTO {} (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES (?, ?, ?, ?, ?)",
            self.table
        );
        // Another instance may revoke the same session or subject at this moment, or remove an
        // expired row: a row that turns up between two of the statements, or goes away, is seen
        // by the next round, as each statement says what the row has to be like for it to count
        for _ in 0..Self::MAX_ATTEMPTS {
            if self.update(kind, issuer, id, revoked_at, expires_at).await?
                || self.is_recorded(kind, issuer, id, revoked_at, expires_at).await?
            {
                return Ok(());
            }
            let inserted = self
                .db
                .update(
                    &insert,
                    &[
                        kind.into(),
                        issuer.into(),
                        id.into(),
                        revoked_at.into(),
                        expires_at.into(),
                    ],
                )
                .await;
            match inserted {
                Ok(_) => return Ok(()),
                // revoked by another instance in between: the next round sees its row
                Err(error) if error.is_duplicate_key() => {}
                Err(error) => return Err(error.into()),
            }
        }
        // not recorded: the handler fails and the SET is delivered again
        Err(
            "The revocation could not be recorded, as other instances kept changing it; it is tried again when the \
             SET is delivered again"
                .into(),
        )
    }

    /// Records the revocation in a row that is there, and says whether a row was changed.
    /// `false` does not say that there is no row: one that has the revocation already, or a more
    /// recent one that is kept for as long, is not changed, see [`is_recorded`](Self::is_recorded).
    async fn update(
        &self,
        kind: &str,
        issuer: &str,
        id: &str,
        revoked_at: i64,
        expires_at: i64,
    ) -> Result<bool, SsfSqlError> {
        // an older revocation, or one of the same time, moves to this one, and is kept for as
        // long as the longer of the two: an instance that began before another one must not
        // shorten what the other one wrote
        let update = format!(
            "UPDATE {} SET REVOKED_AT = ?, EXPIRES_AT = CASE WHEN EXPIRES_AT > ? THEN EXPIRES_AT ELSE ? END WHERE \
             KIND = ? AND ISSUER = ? AND ID = ? AND REVOKED_AT <= ?",
            self.table
        );
        let updated = self
            .db
            .update(
                &update,
                &[
                    revoked_at.into(),
                    expires_at.into(),
                    expires_at.into(),
                    kind.into(),
                    issuer.into(),
                    id.into(),
                    revoked_at.into(),
                ],
            )
            .await?;
        if updated > 0 {
            return Ok(true);
        }
        // an event delivered late does not shorten a more recent revocation, which is only kept
        // for longer, never for less long. The statement asks for a more recent one: a row
        // another instance wrote since the statement above may be an older one, and this
        // revocation would be lost if that row counted as recorded
        let extend = format!(
            "UPDATE {} SET EXPIRES_AT = ? WHERE KIND = ? AND ISSUER = ? AND ID = ? AND REVOKED_AT > ? AND EXPIRES_AT \
             < ?",
            self.table
        );
        let extended = self
            .db
            .update(
                &extend,
                &[
                    expires_at.into(),
                    kind.into(),
                    issuer.into(),
                    id.into(),
                    revoked_at.into(),
                    expires_at.into(),
                ],
            )
            .await?;
        Ok(extended > 0)
    }

    /// Whether the row there is has what was to be recorded: a revocation of this time or a more
    /// recent one, kept for as long at least. That is the row neither update changes, and also a
    /// row an update did set to what it has, on a database that counts the rows whose values
    /// changed and not the ones that matched, as MySQL does.
    async fn is_recorded(
        &self,
        kind: &str,
        issuer: &str,
        id: &str,
        revoked_at: i64,
        expires_at: i64,
    ) -> Result<bool, SsfSqlError> {
        let select = format!(
            "SELECT REVOKED_AT, EXPIRES_AT FROM {} WHERE KIND = ? AND ISSUER = ? AND ID = ?",
            self.table
        );
        let rows = self
            .db
            .query(&select, Some(1), &[kind.into(), issuer.into(), id.into()])
            .await?;
        Ok(rows.first().is_some_and(|row| {
            row.i64(0).is_some_and(|revoked| revoked >= revoked_at)
                && row.i64(1).is_some_and(|expires| expires >= expires_at)
        }))
    }
}

#[async_trait]
impl SsfTokenRevocationStore for SqlSsfTokenRevocationStore {
    async fn revoke_session(&self, issuer: &str, session_id: &str) -> Result<(), BoxError> {
        self.revoke(Self::SESSION, issuer, session_id, (self.clock)()).await
    }

    async fn revoke_subject(&self, issuer: &str, subject: &str, revoked_at: SystemTime) -> Result<(), BoxError> {
        self.revoke(Self::SUBJECT, issuer, subject, revoked_at).await
    }

    async fn is_session_revoked(&self, issuer: &str, session_id: &str) -> Result<bool, BoxError> {
        self.is_revoked(&SsfTokenClaims {
            issuer: Some(issuer.to_owned()),
            subject: None,
            session_id: Some(session_id.to_owned()),
            issued_at: None,
        })
        .await
    }

    async fn subject_revoked_at(&self, issuer: &str, subject: &str) -> Result<Option<SystemTime>, BoxError> {
        let query = format!(
            "SELECT REVOKED_AT FROM {} WHERE KIND = ? AND ISSUER = ? AND ID = ? AND EXPIRES_AT > ?",
            self.table
        );
        let (issuer, subject) = (Kept::of(issuer), Kept::of(subject));
        let rows = self
            .db
            .query(
                &query,
                Some(1),
                &[
                    Self::kind(Self::SUBJECT, &issuer, &subject).into(),
                    issuer.text.into(),
                    subject.text.into(),
                    millis((self.clock)()).into(),
                ],
            )
            .await?;
        Ok(rows.first().and_then(|row| row.i64(0)).map(from_millis))
    }

    async fn is_revoked(&self, claims: &SsfTokenClaims) -> Result<bool, BoxError> {
        let Some(issuer) = &claims.issuer else {
            return Ok(false);
        };
        if claims.session_id.is_none() && claims.subject.is_none() {
            return Ok(false);
        }
        let mut conditions = Vec::new();
        let issuer = Kept::of(issuer);
        let mut args: Vec<SsfSqlValue> = vec![millis((self.clock)()).into(), issuer.text.as_str().into()];
        if let Some(session_id) = &claims.session_id {
            let session_id = Kept::of(session_id);
            conditions.push("(KIND = ? AND ID = ?)");
            args.push(Self::kind(Self::SESSION, &issuer, &session_id).into());
            args.push(session_id.text.into());
        }
        if let Some(subject) = &claims.subject {
            let subject = Kept::of(subject);
            conditions.push("(KIND = ? AND ID = ?)");
            args.push(Self::kind(Self::SUBJECT, &issuer, &subject).into());
            args.push(subject.text.into());
        }
        let query = format!(
            "SELECT KIND, REVOKED_AT FROM {} WHERE EXPIRES_AT > ? AND ISSUER = ? AND ({})",
            self.table,
            conditions.join(" OR ")
        );
        let rows = self.db.query(&query, None, &args).await?;
        let issued_at = claims.issued_at.map(millis);
        Ok(rows.iter().any(|row| {
            row.string(0).is_some_and(|kind| kind.starts_with(Self::SESSION))
                || issued_at.is_none_or(|iat| row.i64(1).is_some_and(|revoked_at| iat <= revoked_at))
        }))
    }
}

#[async_trait]
impl SsfExpiringStore for SqlSsfTokenRevocationStore {
    async fn purge_expired(&self) -> Result<u64, SsfSqlError> {
        let delete = format!("DELETE FROM {} WHERE EXPIRES_AT <= ?", self.table);
        self.db.update(&delete, &[millis((self.clock)()).into()]).await
    }

    fn name(&self) -> &'static str {
        "SqlSsfTokenRevocationStore"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_a_column_cannot_keep_is_kept_as_the_sha256_of_its_utf16_code_units() {
        assert_eq!(
            Kept::of("session-1"),
            Kept {
                text: "session-1".to_owned(),
                hashed: false
            }
        );
        assert!(!Kept::of(&"k".repeat(255)).hashed);
        // as the Java library keeps it: SHA-256 of the UTF-16 code units, high byte first
        let long = Kept::of(&"s".repeat(300));
        assert!(long.hashed);
        assert_eq!(
            long.text,
            "d7461b444dfad14e0f5c7a27f9dda13c04df7eded2f9e1e29b20233a2df268ba"
        );
        let nul = Kept::of("session-\0-1");
        assert!(nul.hashed);
        assert_ne!(nul, Kept::of("session-\0-2"));
        // 128 characters outside of the Basic Multilingual Plane are 256 code units
        assert!(Kept::of(&"\u{1F600}".repeat(128)).hashed);
        assert!(!Kept::of(&"\u{1F600}".repeat(127)).hashed);
        assert_eq!(
            Kept::of(&"\u{1F600}".repeat(128)).text,
            "69788a834f164ac5a37e97a8c99f435a3f7f49a71cffcdf47a126aca41476fc0"
        );
    }
}
