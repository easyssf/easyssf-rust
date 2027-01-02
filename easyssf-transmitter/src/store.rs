//! Where a transmitter keeps its streams, the subjects of its streams and its outbox: in memory
//! by default, which is gone with the process, or in a database (`easyssf-transmitter-sqlx`).
//!
//! Every operation names the issuer of the transmitter, so that several transmitters, one for
//! each tenant for instance, keep their state in one place. A store that fails answers with an
//! error; the transmitter then refuses the request it was working on
//! ([`SsfTransmitterErrorReason::Unavailable`](crate::SsfTransmitterErrorReason::Unavailable)),
//! or leaves what it was delivering for its next look.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use easyssf_core::{BoxError, SsfDeliveryMethod};
use serde_json::{Map, Value};

use crate::outbox::{SsfDeadLetterCause, SsfOutboxEntry, SsfOutboxStatus, SsfOutboxUpdate};
use crate::settings::SsfOutboxSettings;
use crate::stream::SsfEventStream;

/// The streams of the receivers.
#[async_trait]
pub trait SsfStreamStore: Send + Sync + 'static {
    /// The stream with that identifier, `None` if there is none.
    async fn find(&self, issuer: &str, stream_id: &str) -> Result<Option<SsfEventStream>, BoxError>;

    /// The streams of a transmitter, in the order they were created in.
    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfEventStream>, BoxError>;

    /// Adds a stream, or replaces the one with its identifier. When the receiver of a stream
    /// that is there was last seen is kept as the store has it: whoever changes a stream read
    /// it a moment ago, and its receiver may have been seen since.
    async fn save(&self, issuer: &str, stream: &SsfEventStream) -> Result<(), BoxError>;

    /// Notes when the receiver of a stream was last seen, and nothing else of the stream.
    async fn touch(&self, issuer: &str, stream_id: &str, at: SystemTime) -> Result<(), BoxError>;

    /// Removes a stream, and says whether there was one.
    async fn delete(&self, issuer: &str, stream_id: &str) -> Result<bool, BoxError>;
}

/// The subjects the receivers added to and removed from their streams (SSF 1.0, section 8.1.3).
/// A subject is compared as a whole: two subject identifiers are the same if they have the same
/// members with the same values, whatever their order, see [`subject_key`].
#[async_trait]
pub trait SsfStreamSubjectStore: Send + Sync + 'static {
    /// Notes a subject for a stream; one that is noted already stays.
    async fn register(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError>;

    /// Forgets a subject of a stream.
    async fn unregister(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError>;

    /// Forgets the subjects of a stream, which is deleted.
    async fn clear(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError>;

    /// The identifiers of the streams that have one of the given subjects noted.
    async fn streams_with_any(
        &self,
        issuer: &str,
        subjects: &[Map<String, Value>],
    ) -> Result<HashSet<String>, BoxError>;
}

/// The SETs that wait for delivery and what became of them.
#[async_trait]
pub trait SsfOutboxStore: Send + Sync + 'static {
    /// Queues a SET unless its stream has one with that `jti`, whatever became of it. Returns
    /// whether it was queued.
    async fn enqueue_if_absent(&self, issuer: &str, entry: &SsfOutboxEntry) -> Result<bool, BoxError>;

    /// Whether a stream has a SET with that `jti`, whatever became of it.
    async fn has(&self, issuer: &str, stream_id: &str, jti: &str) -> Result<bool, BoxError>;

    /// The SETs of a stream, whatever became of them, in the order they were queued in.
    async fn entries(&self, issuer: &str, stream_id: &str) -> Result<Vec<SsfOutboxEntry>, BoxError>;

    /// The polled SETs of a stream that wait and that the receiver acknowledged become
    /// delivered. Returns how many.
    async fn acknowledge(
        &self,
        issuer: &str,
        stream_id: &str,
        jtis: &[String],
        now: SystemTime,
    ) -> Result<usize, BoxError>;

    /// The polled SETs of a stream that wait and that the receiver reported an error for, each
    /// by its `jti`, are given up. Returns them.
    async fn reject(
        &self,
        issuer: &str,
        stream_id: &str,
        reasons: &HashMap<String, String>,
        now: SystemTime,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError>;

    /// The SETs of a stream that wait to be fetched, the oldest first.
    async fn pending_polls(&self, issuer: &str, stream_id: &str, limit: usize)
    -> Result<Vec<SsfOutboxEntry>, BoxError>;

    /// How many SETs of a stream wait to be fetched.
    async fn count_pending_polls(&self, issuer: &str, stream_id: &str) -> Result<usize, BoxError>;

    /// The SETs that are due to be pushed, the oldest first, for whoever asks to push them: a
    /// store that several instances of an application share hands each SET to one of them, for
    /// `lease` at most, after which another may have it. Each comes with the
    /// [`claim`](SsfOutboxEntry::claim) it is held by, which [`update`](Self::update) is told.
    async fn claim_due_pushes(
        &self,
        issuer: &str,
        now: SystemTime,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError>;

    /// Notes what became of a push, for an entry that still waits to be pushed; one that was
    /// settled or dropped meanwhile is left as it is, and so is one that is polled by now: its
    /// stream changed while it was being pushed, and it is not the pusher's any more.
    ///
    /// `claim` is what the entry was [taken](Self::claim_due_pushes) with: an entry that is
    /// held by another claim by now, or by none, is left as it is. Its lease ran out and another
    /// instance has it, or its stream changed; what this one says of it would undo what the
    /// other does. Without a claim whoever operates the store says what became of an entry,
    /// whoever has it.
    async fn update(
        &self,
        issuer: &str,
        id: &str,
        claim: Option<&str>,
        update: &SsfOutboxUpdate,
    ) -> Result<(), BoxError>;

    /// Hands entries back that were [taken](Self::claim_due_pushes) with the claim and not got
    /// to: they are due as before, for whoever looks next. An entry another claim holds by now is
    /// left. Returns how many were handed back.
    async fn release_claims(&self, issuer: &str, ids: &[String], claim: &str) -> Result<usize, BoxError>;

    /// Drops entries, and says how many there were.
    async fn delete(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError>;

    /// The entry with that identifier, `None` if the transmitter has none.
    async fn find(&self, issuer: &str, id: &str) -> Result<Option<SsfOutboxEntry>, BoxError>;

    /// How many SETs of a delivery method the transmitter has in each status; a status without
    /// entries is missing.
    async fn count_by_status(
        &self,
        issuer: &str,
        delivery: SsfDeliveryMethod,
    ) -> Result<HashMap<SsfOutboxStatus, usize>, BoxError>;

    /// The SETs of a delivery method in a status, the oldest first.
    async fn find_by_status(
        &self,
        issuer: &str,
        delivery: SsfDeliveryMethod,
        status: SsfOutboxStatus,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError>;

    /// Queues entries anew that were given up or delivered: they are tried as if they had just
    /// been queued, with all their attempts. One that still waits is left as it is. Returns how
    /// many were queued anew.
    async fn requeue(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError>;

    /// What waits for a paused stream is held, but for the given event types. An entry somebody
    /// [took](Self::claim_due_pushes) and still holds at `now` stays pending and its holder's, as
    /// for [`change_delivery`](Self::change_delivery): a push that is under way is noted when it
    /// is over, and the SET is not pushed again when the stream is enabled. If the push fails,
    /// the attempt counts as any other: the entry is held by the next look at it, or given up
    /// if that was its last attempt.
    async fn hold(&self, issuer: &str, stream_id: &str, except: &[&str], now: SystemTime) -> Result<(), BoxError>;

    /// What was held for a stream is due again.
    async fn release(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError>;

    /// What waits for a stream is dropped, but for the given event types.
    async fn discard_queued(&self, issuer: &str, stream_id: &str, except: &[&str]) -> Result<(), BoxError>;

    /// What waits for a stream goes the way the stream is delivered now, counted from its first
    /// attempt again. An entry somebody [took](Self::claim_due_pushes) and still holds at `now`
    /// stays as it is and its holder's: a push that is under way is noted when it is over, and
    /// the SET is not delivered a second time the other way. If the push fails, the look
    /// through the outbox finds the entry for a stream that is not pushed to any more and
    /// [hands it over](Self::hand_over).
    async fn change_delivery(
        &self,
        issuer: &str,
        stream_id: &str,
        delivery: SsfDeliveryMethod,
        now: SystemTime,
    ) -> Result<(), BoxError>;

    /// What waits for a stream goes the way the stream is delivered now as
    /// [`change_delivery`](Self::change_delivery) has it, the entries somebody holds included,
    /// which are nobody's afterwards: for the one that holds an entry and finds that it is not
    /// its to deliver.
    async fn hand_over(&self, issuer: &str, stream_id: &str, delivery: SsfDeliveryMethod) -> Result<(), BoxError>;

    /// Gives up what waited longer than [`SsfOutboxSettings::pending_max_age`] and forgets what
    /// was settled long enough ago.
    async fn tidy(&self, issuer: &str, settings: &SsfOutboxSettings, now: SystemTime) -> Result<(), BoxError>;
}

/// A subject as text that is the same for the same members, whatever their order: what a store
/// compares, or hashes, in place of the subject.
pub fn subject_key(subject: &Map<String, Value>) -> String {
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(members) => {
                let mut names: Vec<&String> = members.keys().collect();
                names.sort();
                Value::Object(
                    names
                        .into_iter()
                        .map(|name| (name.clone(), canonical(&members[name])))
                        .collect(),
                )
            }
            Value::Array(elements) => Value::Array(elements.iter().map(canonical).collect()),
            other => other.clone(),
        }
    }
    canonical(&Value::Object(subject.clone())).to_string()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// [`SsfStreamStore`] in memory: gone with the process.
#[derive(Default)]
pub struct InMemorySsfStreamStore {
    /// By issuer, in the order they were created in.
    streams: Mutex<HashMap<String, Vec<SsfEventStream>>>,
}

impl InMemorySsfStreamStore {
    /// A store without a stream.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SsfStreamStore for InMemorySsfStreamStore {
    async fn find(&self, issuer: &str, stream_id: &str) -> Result<Option<SsfEventStream>, BoxError> {
        Ok(lock(&self.streams)
            .get(issuer)
            .and_then(|streams| streams.iter().find(|stream| stream.stream_id() == stream_id).cloned()))
    }

    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfEventStream>, BoxError> {
        Ok(lock(&self.streams).get(issuer).cloned().unwrap_or_default())
    }

    async fn save(&self, issuer: &str, stream: &SsfEventStream) -> Result<(), BoxError> {
        let mut streams = lock(&self.streams);
        let streams = streams.entry(issuer.to_owned()).or_default();
        match streams.iter_mut().find(|known| known.stream_id() == stream.stream_id()) {
            Some(known) => *known = stream.clone().with_last_activity_at(known.last_activity_at()),
            None => streams.push(stream.clone()),
        }
        Ok(())
    }

    async fn touch(&self, issuer: &str, stream_id: &str, at: SystemTime) -> Result<(), BoxError> {
        if let Some(known) = lock(&self.streams)
            .get_mut(issuer)
            .and_then(|streams| streams.iter_mut().find(|known| known.stream_id() == stream_id))
        {
            *known = known.clone().with_last_activity_at(at);
        }
        Ok(())
    }

    async fn delete(&self, issuer: &str, stream_id: &str) -> Result<bool, BoxError> {
        let mut streams = lock(&self.streams);
        let Some(streams) = streams.get_mut(issuer) else {
            return Ok(false);
        };
        let before = streams.len();
        streams.retain(|known| known.stream_id() != stream_id);
        Ok(streams.len() < before)
    }
}

/// [`SsfStreamSubjectStore`] in memory: gone with the process.
#[derive(Default)]
pub struct InMemorySsfStreamSubjectStore {
    /// By issuer and stream: the keys of the subjects.
    registered: Mutex<HashMap<(String, String), HashSet<String>>>,
}

impl InMemorySsfStreamSubjectStore {
    /// A store without a subject.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SsfStreamSubjectStore for InMemorySsfStreamSubjectStore {
    async fn register(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError> {
        lock(&self.registered)
            .entry((issuer.to_owned(), stream_id.to_owned()))
            .or_default()
            .insert(subject_key(subject));
        Ok(())
    }

    async fn unregister(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError> {
        if let Some(subjects) = lock(&self.registered).get_mut(&(issuer.to_owned(), stream_id.to_owned())) {
            subjects.remove(&subject_key(subject));
        }
        Ok(())
    }

    async fn clear(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError> {
        lock(&self.registered).remove(&(issuer.to_owned(), stream_id.to_owned()));
        Ok(())
    }

    async fn streams_with_any(
        &self,
        issuer: &str,
        subjects: &[Map<String, Value>],
    ) -> Result<HashSet<String>, BoxError> {
        let keys: HashSet<String> = subjects.iter().map(subject_key).collect();
        Ok(lock(&self.registered)
            .iter()
            .filter(|((of, _), known)| of == issuer && !known.is_disjoint(&keys))
            .map(|((_, stream_id), _)| stream_id.clone())
            .collect())
    }
}

/// [`SsfOutboxStore`] in memory: gone with the process, and for one instance of an application,
/// which hands a SET that is due to whoever asks.
#[derive(Default)]
pub struct InMemorySsfOutboxStore {
    /// By issuer, in the order they were queued in.
    entries: Mutex<HashMap<String, Vec<SsfOutboxEntry>>>,
    /// Until when a claim holds, by the claim.
    leases: Mutex<HashMap<String, SystemTime>>,
}

impl InMemorySsfOutboxStore {
    /// An outbox without a SET.
    pub fn new() -> Self {
        Self::default()
    }

    fn with<T>(&self, issuer: &str, act: impl FnOnce(&mut Vec<SsfOutboxEntry>) -> T) -> T {
        act(lock(&self.entries).entry(issuer.to_owned()).or_default())
    }

    /// What waits for a stream under another delivery method goes the way of the stream; what
    /// somebody holds at `held_at` is left, if a time is given.
    fn move_to(&self, issuer: &str, stream_id: &str, delivery: SsfDeliveryMethod, held_at: Option<SystemTime>) {
        let leases = lock(&self.leases).clone();
        let held = |entry: &SsfOutboxEntry| {
            let until = entry.claim.as_ref().and_then(|claim| leases.get(claim));
            matches!((held_at, until), (Some(now), Some(until)) if *until > now)
        };
        self.with(issuer, |entries| {
            for entry in entries.iter_mut() {
                if entry.stream_id == stream_id && entry.waits() && entry.delivery != delivery && !held(entry) {
                    entry.delivery = delivery;
                    entry.claim = None;
                    entry.attempts = 0;
                    entry.next_attempt_at = None;
                }
            }
        });
    }
}

#[async_trait]
impl SsfOutboxStore for InMemorySsfOutboxStore {
    async fn enqueue_if_absent(&self, issuer: &str, entry: &SsfOutboxEntry) -> Result<bool, BoxError> {
        Ok(self.with(issuer, |entries| {
            if entries
                .iter()
                .any(|known| known.stream_id == entry.stream_id && known.jti == entry.jti)
            {
                return false;
            }
            entries.push(entry.clone());
            true
        }))
    }

    async fn has(&self, issuer: &str, stream_id: &str, jti: &str) -> Result<bool, BoxError> {
        Ok(self.with(issuer, |entries| {
            entries
                .iter()
                .any(|entry| entry.stream_id == stream_id && entry.jti == jti)
        }))
    }

    async fn entries(&self, issuer: &str, stream_id: &str) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        Ok(self.with(issuer, |entries| {
            entries
                .iter()
                .filter(|entry| entry.stream_id == stream_id)
                .cloned()
                .collect()
        }))
    }

    async fn acknowledge(
        &self,
        issuer: &str,
        stream_id: &str,
        jtis: &[String],
        now: SystemTime,
    ) -> Result<usize, BoxError> {
        Ok(self.with(issuer, |entries| {
            let mut settled = 0;
            for entry in entries.iter_mut() {
                if entry.stream_id == stream_id
                    && entry.delivery == SsfDeliveryMethod::Poll
                    && entry.waits()
                    && jtis.contains(&entry.jti)
                {
                    entry.status = SsfOutboxStatus::Delivered;
                    entry.settled_at = Some(now);
                    settled += 1;
                }
            }
            settled
        }))
    }

    async fn reject(
        &self,
        issuer: &str,
        stream_id: &str,
        reasons: &HashMap<String, String>,
        now: SystemTime,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        Ok(self.with(issuer, |entries| {
            let mut refused = Vec::new();
            for entry in entries.iter_mut() {
                if entry.stream_id == stream_id
                    && entry.delivery == SsfDeliveryMethod::Poll
                    && entry.waits()
                    && let Some(reason) = reasons.get(&entry.jti)
                {
                    entry.status = SsfOutboxStatus::DeadLetter;
                    entry.dead_letter_cause = Some(SsfDeadLetterCause::ReceiverError);
                    entry.last_error = Some(reason.clone());
                    entry.settled_at = Some(now);
                    refused.push(entry.clone());
                }
            }
            refused
        }))
    }

    async fn pending_polls(
        &self,
        issuer: &str,
        stream_id: &str,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        Ok(self.with(issuer, |entries| {
            entries
                .iter()
                .filter(|entry| {
                    entry.stream_id == stream_id
                        && entry.delivery == SsfDeliveryMethod::Poll
                        && entry.status == SsfOutboxStatus::Pending
                })
                .take(limit)
                .cloned()
                .collect()
        }))
    }

    async fn count_pending_polls(&self, issuer: &str, stream_id: &str) -> Result<usize, BoxError> {
        Ok(self.pending_polls(issuer, stream_id, usize::MAX).await?.len())
    }

    async fn claim_due_pushes(
        &self,
        issuer: &str,
        now: SystemTime,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        // one process: nobody else pushes, so that a SET is not kept from who asks again. The
        // claim it gets says who asked last, and what one who asked before says changes nothing
        let claim = uuid::Uuid::new_v4().to_string();
        {
            let mut leases = lock(&self.leases);
            leases.retain(|_, until| *until > now);
            leases.insert(claim.clone(), now + lease);
        }
        Ok(self.with(issuer, |entries| {
            entries
                .iter_mut()
                .filter(|entry| {
                    entry.delivery == SsfDeliveryMethod::Push
                        && entry.status == SsfOutboxStatus::Pending
                        && entry.next_attempt_at.is_none_or(|at| at <= now)
                })
                .take(limit)
                .map(|entry| {
                    entry.claim = Some(claim.clone());
                    entry.clone()
                })
                .collect()
        }))
    }

    async fn update(
        &self,
        issuer: &str,
        id: &str,
        claim: Option<&str>,
        update: &SsfOutboxUpdate,
    ) -> Result<(), BoxError> {
        self.with(issuer, |entries| {
            let pushed = |entry: &&mut SsfOutboxEntry| {
                entry.id == id
                    && entry.waits()
                    && entry.delivery == SsfDeliveryMethod::Push
                    && claim.is_none_or(|claim| entry.claim.as_deref() == Some(claim))
            };
            if let Some(entry) = entries.iter_mut().find(pushed) {
                update.apply(entry);
            }
        });
        Ok(())
    }

    async fn release_claims(&self, issuer: &str, ids: &[String], claim: &str) -> Result<usize, BoxError> {
        Ok(self.with(issuer, |entries| {
            let mut released = 0;
            for entry in entries.iter_mut() {
                if ids.contains(&entry.id) && entry.claim.as_deref() == Some(claim) {
                    entry.claim = None;
                    released += 1;
                }
            }
            released
        }))
    }

    async fn delete(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError> {
        Ok(self.with(issuer, |entries| {
            let before = entries.len();
            entries.retain(|entry| !ids.contains(&entry.id));
            before - entries.len()
        }))
    }

    async fn find(&self, issuer: &str, id: &str) -> Result<Option<SsfOutboxEntry>, BoxError> {
        Ok(self.with(issuer, |entries| entries.iter().find(|entry| entry.id == id).cloned()))
    }

    async fn count_by_status(
        &self,
        issuer: &str,
        delivery: SsfDeliveryMethod,
    ) -> Result<HashMap<SsfOutboxStatus, usize>, BoxError> {
        Ok(self.with(issuer, |entries| {
            let mut counts = HashMap::new();
            for entry in entries.iter().filter(|entry| entry.delivery == delivery) {
                *counts.entry(entry.status).or_insert(0) += 1;
            }
            counts
        }))
    }

    async fn find_by_status(
        &self,
        issuer: &str,
        delivery: SsfDeliveryMethod,
        status: SsfOutboxStatus,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, BoxError> {
        Ok(self.with(issuer, |entries| {
            entries
                .iter()
                .filter(|entry| entry.delivery == delivery && entry.status == status)
                .take(limit)
                .cloned()
                .collect()
        }))
    }

    async fn requeue(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError> {
        Ok(self.with(issuer, |entries| {
            let mut queued = 0;
            for entry in entries.iter_mut() {
                if ids.contains(&entry.id) && !entry.waits() {
                    entry.requeue();
                    queued += 1;
                }
            }
            queued
        }))
    }

    async fn hold(&self, issuer: &str, stream_id: &str, except: &[&str], now: SystemTime) -> Result<(), BoxError> {
        let leases = lock(&self.leases).clone();
        let taken = |entry: &SsfOutboxEntry| {
            let until = entry.claim.as_ref().and_then(|claim| leases.get(claim));
            until.is_some_and(|until| *until > now)
        };
        self.with(issuer, |entries| {
            for entry in entries.iter_mut() {
                if entry.stream_id == stream_id
                    && entry.status == SsfOutboxStatus::Pending
                    && !except.contains(&entry.event_type.as_str())
                    && !taken(entry)
                {
                    entry.claim = None;
                    entry.status = SsfOutboxStatus::Held;
                }
            }
        });
        Ok(())
    }

    async fn release(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError> {
        self.with(issuer, |entries| {
            for entry in entries.iter_mut() {
                if entry.stream_id == stream_id && entry.status == SsfOutboxStatus::Held {
                    entry.status = SsfOutboxStatus::Pending;
                }
            }
        });
        Ok(())
    }

    async fn discard_queued(&self, issuer: &str, stream_id: &str, except: &[&str]) -> Result<(), BoxError> {
        self.with(issuer, |entries| {
            entries.retain(|entry| {
                !(entry.stream_id == stream_id && entry.waits() && !except.contains(&entry.event_type.as_str()))
            });
        });
        Ok(())
    }

    async fn change_delivery(
        &self,
        issuer: &str,
        stream_id: &str,
        delivery: SsfDeliveryMethod,
        now: SystemTime,
    ) -> Result<(), BoxError> {
        self.move_to(issuer, stream_id, delivery, Some(now));
        Ok(())
    }

    async fn hand_over(&self, issuer: &str, stream_id: &str, delivery: SsfDeliveryMethod) -> Result<(), BoxError> {
        self.move_to(issuer, stream_id, delivery, None);
        Ok(())
    }

    async fn tidy(&self, issuer: &str, settings: &SsfOutboxSettings, now: SystemTime) -> Result<(), BoxError> {
        let older = |since: SystemTime, age| now.duration_since(since).is_ok_and(|waited| waited > age);
        self.with(issuer, |entries| {
            for entry in entries.iter_mut() {
                let (pending_max_age, ..) = settings.retention(entry.delivery);
                if entry.waits() && older(entry.queued_at, pending_max_age) {
                    entry.claim = None;
                    entry.status = SsfOutboxStatus::DeadLetter;
                    entry.dead_letter_cause = Some(SsfDeadLetterCause::PendingMaxAge);
                    entry.settled_at = Some(now);
                }
            }
            entries.retain(|entry| {
                let (_, delivered_retention, dead_letter_retention) = settings.retention(entry.delivery);
                match (entry.status, entry.settled_at) {
                    (SsfOutboxStatus::Delivered, Some(at)) => !older(at, delivered_retention),
                    (SsfOutboxStatus::DeadLetter, Some(at)) => !older(at, dead_letter_retention),
                    _ => true,
                }
            });
        });
        Ok(())
    }
}

/// Every store is one behind an `Arc` as well, so that a caller can keep a handle.
macro_rules! forward {
    ($store:ident { $(async fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty;)+ }) => {
        #[async_trait]
        impl<T: $store> $store for Arc<T> {
            $(async fn $name(&self $(, $arg: $ty)*) -> $ret {
                (**self).$name($($arg),*).await
            })+
        }

        #[async_trait]
        impl $store for Arc<dyn $store> {
            $(async fn $name(&self $(, $arg: $ty)*) -> $ret {
                (**self).$name($($arg),*).await
            })+
        }
    };
}

forward!(SsfStreamStore {
    async fn find(&self, issuer: &str, stream_id: &str) -> Result<Option<SsfEventStream>, BoxError>;
    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfEventStream>, BoxError>;
    async fn save(&self, issuer: &str, stream: &SsfEventStream) -> Result<(), BoxError>;
    async fn touch(&self, issuer: &str, stream_id: &str, at: SystemTime) -> Result<(), BoxError>;
    async fn delete(&self, issuer: &str, stream_id: &str) -> Result<bool, BoxError>;
});

forward!(SsfStreamSubjectStore {
    async fn register(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError>;
    async fn unregister(&self, issuer: &str, stream_id: &str, subject: &Map<String, Value>) -> Result<(), BoxError>;
    async fn clear(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError>;
    async fn streams_with_any(&self, issuer: &str, subjects: &[Map<String, Value>]) -> Result<HashSet<String>, BoxError>;
});

forward!(SsfOutboxStore {
    async fn enqueue_if_absent(&self, issuer: &str, entry: &SsfOutboxEntry) -> Result<bool, BoxError>;
    async fn has(&self, issuer: &str, stream_id: &str, jti: &str) -> Result<bool, BoxError>;
    async fn entries(&self, issuer: &str, stream_id: &str) -> Result<Vec<SsfOutboxEntry>, BoxError>;
    async fn acknowledge(&self, issuer: &str, stream_id: &str, jtis: &[String], now: SystemTime) -> Result<usize, BoxError>;
    async fn reject(&self, issuer: &str, stream_id: &str, reasons: &HashMap<String, String>, now: SystemTime) -> Result<Vec<SsfOutboxEntry>, BoxError>;
    async fn pending_polls(&self, issuer: &str, stream_id: &str, limit: usize) -> Result<Vec<SsfOutboxEntry>, BoxError>;
    async fn count_pending_polls(&self, issuer: &str, stream_id: &str) -> Result<usize, BoxError>;
    async fn claim_due_pushes(&self, issuer: &str, now: SystemTime, limit: usize, lease: Duration) -> Result<Vec<SsfOutboxEntry>, BoxError>;
    async fn update(&self, issuer: &str, id: &str, claim: Option<&str>, update: &SsfOutboxUpdate) -> Result<(), BoxError>;
    async fn release_claims(&self, issuer: &str, ids: &[String], claim: &str) -> Result<usize, BoxError>;
    async fn delete(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError>;
    async fn find(&self, issuer: &str, id: &str) -> Result<Option<SsfOutboxEntry>, BoxError>;
    async fn count_by_status(&self, issuer: &str, delivery: SsfDeliveryMethod) -> Result<HashMap<SsfOutboxStatus, usize>, BoxError>;
    async fn find_by_status(&self, issuer: &str, delivery: SsfDeliveryMethod, status: SsfOutboxStatus, limit: usize) -> Result<Vec<SsfOutboxEntry>, BoxError>;
    async fn requeue(&self, issuer: &str, ids: &[String]) -> Result<usize, BoxError>;
    async fn hold(&self, issuer: &str, stream_id: &str, except: &[&str], now: SystemTime) -> Result<(), BoxError>;
    async fn release(&self, issuer: &str, stream_id: &str) -> Result<(), BoxError>;
    async fn discard_queued(&self, issuer: &str, stream_id: &str, except: &[&str]) -> Result<(), BoxError>;
    async fn change_delivery(&self, issuer: &str, stream_id: &str, delivery: SsfDeliveryMethod, now: SystemTime) -> Result<(), BoxError>;
    async fn hand_over(&self, issuer: &str, stream_id: &str, delivery: SsfDeliveryMethod) -> Result<(), BoxError>;
    async fn tidy(&self, issuer: &str, settings: &SsfOutboxSettings, now: SystemTime) -> Result<(), BoxError>;
});

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[tokio::test]
    async fn subject_is_compared_as_a_whole_whatever_the_order_of_its_members() {
        let subjects = InMemorySsfStreamSubjectStore::new();
        let alice = object(json!({ "format": "iss_sub", "iss": "https://idp", "sub": "alice" }));
        subjects.register("tx", "s", &alice).await.unwrap();
        let has = |issuer: &'static str, subject: Value| {
            let subjects = &subjects;
            async move {
                subjects
                    .streams_with_any(issuer, &[object(subject)])
                    .await
                    .unwrap()
                    .contains("s")
            }
        };
        assert!(
            has(
                "tx",
                json!({ "sub": "alice", "iss": "https://idp", "format": "iss_sub" })
            )
            .await
        );
        assert!(
            !has(
                "tx",
                json!({ "format": "iss_sub", "iss": "https://idp", "sub": "Alice" })
            )
            .await
        );
        // of another transmitter
        assert!(
            !has(
                "other",
                json!({ "format": "iss_sub", "iss": "https://idp", "sub": "alice" })
            )
            .await
        );
        subjects
            .unregister(
                "tx",
                "s",
                &object(json!({ "format": "iss_sub", "sub": "alice", "iss": "https://idp" })),
            )
            .await
            .unwrap();
        assert!(!has("tx", Value::Object(alice.clone())).await);
        subjects.register("tx", "s", &alice).await.unwrap();
        subjects.clear("tx", "s").await.unwrap();
        assert!(!has("tx", Value::Object(alice)).await);
    }
}
