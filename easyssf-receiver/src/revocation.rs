//! Token revocation: what `session-revoked` events revoke, for resource servers to check.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use easyssf_core::event_types;

use crate::event::{SsfEventContext, SsfEventHandler};
use crate::{BoxError, Clock, system_clock};

/// The claims of an access token or session the revocation check reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsfTokenClaims {
    /// The `iss` claim; a token without one is not revoked.
    pub issuer: Option<String>,
    /// The `sub` claim.
    pub subject: Option<String>,
    /// The `sid` claim.
    pub session_id: Option<String>,
    /// The `iat` claim, or the time a session was established.
    pub issued_at: Option<SystemTime>,
}

/// Remembers which sessions and subjects were revoked, so that their access tokens can be
/// rejected. Implement it on top of a shared store to share revocations between the instances
/// of a resource server, since a SET is pushed to only one of them.
///
/// Sessions and subjects are scoped to the issuer of their tokens: a subject `alice` of one
/// issuer is not the subject `alice` of another. Events name that issuer in an `iss_sub`
/// identifier; for identifiers without one, the transmitter that sent the event is taken to be
/// the issuer.
///
/// Revocations only need to be kept for as long as an access token issued before the revocation
/// can still be valid, i.e. for the maximum access token lifetime.
#[async_trait]
pub trait SsfTokenRevocationStore: Send + Sync + 'static {
    /// Revokes all access tokens bound to the given session (the `sid` claim).
    async fn revoke_session(&self, issuer: &str, session_id: &str) -> Result<(), BoxError>;

    /// Revokes all access tokens of the given subject (the `sub` claim) that were issued at or
    /// before `revoked_at`.
    async fn revoke_subject(&self, issuer: &str, subject: &str, revoked_at: SystemTime) -> Result<(), BoxError>;

    /// Whether the session was revoked.
    async fn is_session_revoked(&self, issuer: &str, session_id: &str) -> Result<bool, BoxError>;

    /// The time up to which the tokens of the given subject are revoked: the time of the most
    /// recent revocation, or `None` if the subject is not revoked.
    async fn subject_revoked_at(&self, issuer: &str, subject: &str) -> Result<Option<SystemTime>, BoxError>;

    /// Whether an access token was revoked: it is bound to a revoked session, or it belongs to a
    /// revoked subject and was issued at or before the revocation. A token without an issuer is
    /// not revoked.
    async fn is_revoked(&self, claims: &SsfTokenClaims) -> Result<bool, BoxError> {
        let Some(issuer) = &claims.issuer else {
            return Ok(false);
        };
        if let Some(session_id) = &claims.session_id
            && self.is_session_revoked(issuer, session_id).await?
        {
            return Ok(true);
        }
        let Some(subject) = &claims.subject else {
            return Ok(false);
        };
        let revoked_at = self.subject_revoked_at(issuer, subject).await?;
        Ok(revoked_at.is_some_and(|at| claims.issued_at.is_none_or(|iat| iat <= at)))
    }
}

#[async_trait]
impl<T: SsfTokenRevocationStore> SsfTokenRevocationStore for Arc<T> {
    async fn revoke_session(&self, issuer: &str, session_id: &str) -> Result<(), BoxError> {
        (**self).revoke_session(issuer, session_id).await
    }

    async fn revoke_subject(&self, issuer: &str, subject: &str, revoked_at: SystemTime) -> Result<(), BoxError> {
        (**self).revoke_subject(issuer, subject, revoked_at).await
    }

    async fn is_session_revoked(&self, issuer: &str, session_id: &str) -> Result<bool, BoxError> {
        (**self).is_session_revoked(issuer, session_id).await
    }

    async fn subject_revoked_at(&self, issuer: &str, subject: &str) -> Result<Option<SystemTime>, BoxError> {
        (**self).subject_revoked_at(issuer, subject).await
    }

    async fn is_revoked(&self, claims: &SsfTokenClaims) -> Result<bool, BoxError> {
        (**self).is_revoked(claims).await
    }
}

#[async_trait]
impl SsfTokenRevocationStore for Arc<dyn SsfTokenRevocationStore> {
    async fn revoke_session(&self, issuer: &str, session_id: &str) -> Result<(), BoxError> {
        (**self).revoke_session(issuer, session_id).await
    }

    async fn revoke_subject(&self, issuer: &str, subject: &str, revoked_at: SystemTime) -> Result<(), BoxError> {
        (**self).revoke_subject(issuer, subject, revoked_at).await
    }

    async fn is_session_revoked(&self, issuer: &str, session_id: &str) -> Result<bool, BoxError> {
        (**self).is_session_revoked(issuer, session_id).await
    }

    async fn subject_revoked_at(&self, issuer: &str, subject: &str) -> Result<Option<SystemTime>, BoxError> {
        (**self).subject_revoked_at(issuer, subject).await
    }

    async fn is_revoked(&self, claims: &SsfTokenClaims) -> Result<bool, BoxError> {
        (**self).is_revoked(claims).await
    }
}

/// The revocation of a subject in an [`InMemorySsfTokenRevocationStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsfSubjectRevocation {
    /// The time up to which the tokens of the subject are revoked.
    pub revoked_at: SystemTime,
    /// When the store forgets the revocation.
    pub expires_at: SystemTime,
}

/// Decides what an [`InMemorySsfTokenRevocationStore`] keeps for a subject that has a revocation
/// and is revoked again: the existing revocation, which may be expired, the new one, and the time
/// of the new revocation.
pub type SsfSubjectRevocationMerge =
    Arc<dyn Fn(SsfSubjectRevocation, SsfSubjectRevocation, SystemTime) -> SsfSubjectRevocation + Send + Sync>;

/// [`SsfTokenRevocationStore`] that keeps revocations in memory for a fixed time. Its content is
/// lost on restart and not shared between instances.
///
/// An expired revocation is no longer answered from the moment it expires. It is removed from
/// memory with a revocation that follows, at most once a minute: going through all revocations
/// with every new one would make a burst of them slow.
pub struct InMemorySsfTokenRevocationStore {
    sessions: Mutex<HashMap<(String, String), SystemTime>>,
    subjects: Mutex<HashMap<(String, String), SsfSubjectRevocation>>,
    ttl: Duration,
    cleanup_interval: Duration,
    /// `None` until the first revocation, as the clock may be replaced after `new`.
    next_cleanup: Mutex<Option<SystemTime>>,
    merge: SsfSubjectRevocationMerge,
    clock: Clock,
}

impl InMemorySsfTokenRevocationStore {
    /// The time to live by default: 24 hours.
    pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

    const MAX_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

    /// A store that remembers a revocation for `ttl`, at least the maximum access token lifetime.
    ///
    /// # Panics
    ///
    /// If `ttl` is zero.
    pub fn new(ttl: Duration) -> Self {
        assert!(!ttl.is_zero(), "ttl must be positive");
        Self {
            sessions: Mutex::new(HashMap::new()),
            subjects: Mutex::new(HashMap::new()),
            ttl,
            cleanup_interval: ttl.min(Self::MAX_CLEANUP_INTERVAL),
            next_cleanup: Mutex::new(None),
            merge: Arc::new(Self::merge),
            clock: system_clock(),
        }
    }

    /// What the store keeps by default for a subject that has a revocation and is revoked again:
    /// the later time of revocation with the expiry of the new one, as an event delivered late
    /// must not shorten a more recent revocation. A revocation that is expired does not count;
    /// it is only still there because expired ones are not removed with every revocation.
    pub fn merge(existing: SsfSubjectRevocation, added: SsfSubjectRevocation, now: SystemTime) -> SsfSubjectRevocation {
        if existing.expires_at > now && existing.revoked_at > added.revoked_at {
            SsfSubjectRevocation {
                revoked_at: existing.revoked_at,
                expires_at: added.expires_at,
            }
        } else {
            added
        }
    }

    /// Replaces the rule for a subject that is revoked again, [`merge`](Self::merge) by default.
    pub fn with_merge(
        mut self,
        merge: impl Fn(SsfSubjectRevocation, SsfSubjectRevocation, SystemTime) -> SsfSubjectRevocation
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.merge = Arc::new(merge);
        self
    }

    /// The number of revocations in memory, the expired ones that were not removed yet included.
    pub fn len(&self) -> usize {
        self.sessions.lock().unwrap().len() + self.subjects.lock().unwrap().len()
    }

    /// Whether no revocation is in memory.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The clock the time to live is measured by.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Removes the expired revocations, at most once per cleanup interval. Each map is purged
    /// under its lock, in which revocations are made as well, so a revocation renewed meanwhile
    /// is seen with its new expiry and kept.
    fn remove_expired(&self, now: SystemTime) {
        {
            let mut next_cleanup = self.next_cleanup.lock().unwrap();
            match *next_cleanup {
                Some(next) if now >= next => *next_cleanup = Some(now + self.cleanup_interval),
                Some(_) => return,
                None => {
                    *next_cleanup = Some(now + self.cleanup_interval);
                    return;
                }
            }
        }
        self.sessions.lock().unwrap().retain(|_, expires_at| *expires_at > now);
        self.subjects
            .lock()
            .unwrap()
            .retain(|_, revocation| revocation.expires_at > now);
    }
}

impl Default for InMemorySsfTokenRevocationStore {
    fn default() -> Self {
        Self::new(Self::DEFAULT_TTL)
    }
}

#[async_trait]
impl SsfTokenRevocationStore for InMemorySsfTokenRevocationStore {
    async fn revoke_session(&self, issuer: &str, session_id: &str) -> Result<(), BoxError> {
        let now = (self.clock)();
        self.remove_expired(now);
        self.sessions
            .lock()
            .unwrap()
            .insert((issuer.to_owned(), session_id.to_owned()), now + self.ttl);
        Ok(())
    }

    async fn revoke_subject(&self, issuer: &str, subject: &str, revoked_at: SystemTime) -> Result<(), BoxError> {
        let now = (self.clock)();
        self.remove_expired(now);
        let added = SsfSubjectRevocation {
            revoked_at,
            expires_at: now + self.ttl,
        };
        let mut subjects = self.subjects.lock().unwrap();
        subjects
            .entry((issuer.to_owned(), subject.to_owned()))
            .and_modify(|existing| *existing = (self.merge)(*existing, added, now))
            .or_insert(added);
        Ok(())
    }

    async fn is_session_revoked(&self, issuer: &str, session_id: &str) -> Result<bool, BoxError> {
        let now = (self.clock)();
        Ok(self
            .sessions
            .lock()
            .unwrap()
            .get(&(issuer.to_owned(), session_id.to_owned()))
            .is_some_and(|expires_at| *expires_at > now))
    }

    async fn subject_revoked_at(&self, issuer: &str, subject: &str) -> Result<Option<SystemTime>, BoxError> {
        let now = (self.clock)();
        Ok(self
            .subjects
            .lock()
            .unwrap()
            .get(&(issuer.to_owned(), subject.to_owned()))
            .filter(|revocation| revocation.expires_at > now)
            .map(|revocation| revocation.revoked_at))
    }
}

/// Records the session or subject of revocation events (by default CAEP `session-revoked`) in the
/// [`SsfTokenRevocationStore`].
///
/// A session event that names a session revokes the tokens of that session; one that only names
/// a user revokes all tokens of that user issued up to the time of the event. A user event (none
/// by default, `CaepCredentialChange` or `RiscAccountDisabled` for instance) is about the user
/// even if its subject names a session as well: it revokes all tokens of the user issued up to
/// the time of the event, and only where the subject names nothing but a session, the tokens of
/// that session.
///
/// Tokens are revoked at the issuer the subject names, else at the transmitter, and only at an
/// issuer the transmitter is responsible for ([`SsfEventContext::subject_issuers`]): an event
/// whose subject names another issuer is ignored.
pub struct SsfTokenRevocationEventHandler {
    store: Arc<dyn SsfTokenRevocationStore>,
    session_event_types: Vec<String>,
    user_event_types: Vec<String>,
}

impl SsfTokenRevocationEventHandler {
    /// The event types that revoke sessions by default: `CaepSessionRevoked`.
    pub const DEFAULT_SESSION_EVENT_TYPES: [&'static str; 1] = ["CaepSessionRevoked"];

    /// A handler that records what `CaepSessionRevoked` events revoke in `store`.
    pub fn new(store: impl SsfTokenRevocationStore) -> Self {
        Self::with_event_types(store, &Self::DEFAULT_SESSION_EVENT_TYPES.map(str::to_owned), &[])
    }

    /// A handler for the given event types (alias or URI): `session_event_types` revoke the
    /// session they name, or all tokens of the user if they name none; `user_event_types` revoke
    /// all tokens of the user they name, whether or not the event names a session.
    pub fn with_event_types(
        store: impl SsfTokenRevocationStore,
        session_event_types: &[String],
        user_event_types: &[String],
    ) -> Self {
        Self {
            store: Arc::new(store),
            session_event_types: session_event_types.iter().map(|e| event_types::resolve(e)).collect(),
            user_event_types: user_event_types.iter().map(|e| event_types::resolve(e)).collect(),
        }
    }

    async fn revoke(&self, context: &SsfEventContext, event_type: &str, user_event: bool) -> Result<(), BoxError> {
        let subject = context.subject_for(event_type);
        // widened to the user where the subject tells one; a subject that only names a session
        // still revokes that
        let subject = if user_event && subject.without_session().subject().is_some() {
            subject.without_session()
        } else {
            subject
        };
        let revoked_at = context.event_timestamp(event_type);
        let alias = event_types::alias_of(event_type);
        let transmitter = context.event_token().issuer();
        if let Some(session_id) = subject.session_id() {
            let session = subject.session().expect("a session id comes from a session");
            let issuer = session
                .issuer()
                .or_else(|| subject.user().and_then(|user| user.issuer()))
                .unwrap_or(transmitter);
            if !is_subject_issuer(context, &alias, issuer) {
                return Ok(());
            }
            self.store.revoke_session(issuer, session_id).await?;
            tracing::info!(
                event = alias,
                session = session_id,
                issuer,
                "revoked access tokens of session"
            );
        } else if let Some(sub) = subject.subject() {
            let issuer = subject
                .user_identifier()
                .and_then(|user| user.issuer())
                .unwrap_or(transmitter);
            if !is_subject_issuer(context, &alias, issuer) {
                return Ok(());
            }
            self.store.revoke_subject(issuer, sub, revoked_at).await?;
            tracing::info!(event = alias, subject = sub, issuer, "revoked access tokens of subject");
        } else if let Some(opaque_id) = subject.opaque_id() {
            // an opaque identifier does not tell whether it names a session or a user
            self.store.revoke_session(transmitter, opaque_id).await?;
            self.store.revoke_subject(transmitter, opaque_id, revoked_at).await?;
            tracing::info!(
                event = alias,
                id = opaque_id,
                issuer = transmitter,
                "revoked access tokens of session or subject"
            );
        } else {
            tracing::warn!(
                event = alias,
                jti = context.event_token().jti(),
                "event has no subject that identifies a session or user by sid or sub, no tokens were revoked"
            );
        }
        Ok(())
    }
}

/// Whether the transmitter of the event may revoke tokens of the given issuer: its own, or one it
/// was given besides ([`SsfEventContext::subject_issuers`]). The signature of a SET proves who
/// sent it, not that the sender is responsible for the subject.
fn is_subject_issuer(context: &SsfEventContext, alias: &str, issuer: &str) -> bool {
    if context.is_subject_issuer(issuer) {
        return true;
    }
    tracing::warn!(
        event = alias,
        jti = context.event_token().jti(),
        issuer,
        transmitter = context.event_token().issuer(),
        "event names a subject of an issuer the transmitter is not responsible for, no tokens were revoked"
    );
    false
}

impl SsfEventHandler for SsfTokenRevocationEventHandler {
    async fn handle(&self, context: SsfEventContext) -> Result<(), BoxError> {
        for event_type in &self.session_event_types {
            if context.has_event(event_type) {
                self.revoke(&context, event_type, false).await?;
            }
        }
        for event_type in &self.user_event_types {
            if context.has_event(event_type) {
                self.revoke(&context, event_type, true).await?;
            }
        }
        Ok(())
    }
}
