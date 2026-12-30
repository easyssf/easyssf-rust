//! The SETs that wait for delivery and what became of them.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::SystemTime;

use easyssf_core::SsfDeliveryMethod;

use crate::settings::SsfOutboxSettings;

/// What became of a SET in the outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfOutboxStatus {
    /// Waits to be pushed, or to be fetched with the next poll.
    Pending,
    /// Its stream is paused; it becomes pending when the stream is enabled again.
    Held,
    /// The receiver accepted the push or acknowledged it in a poll request; kept for a while so
    /// that the same SET is not queued twice.
    Delivered,
    /// Given up, see [`SsfDeadLetterCause`]; kept for a while for whoever operates the
    /// transmitter.
    DeadLetter,
}

/// Why a SET was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfDeadLetterCause {
    /// Every attempt to push it failed.
    AttemptsExhausted,
    /// The receiver refused the push with 400 (RFC 8935, section 2.3), or its endpoint is not
    /// one the transmitter pushes to: it would be refused again.
    Refused,
    /// Its stream is gone, or no longer pushed to.
    Orphaned,
    /// It waited too long.
    PendingMaxAge,
    /// The receiver reported an error for it when it fetched it (`setErrs`, RFC 8936, section
    /// 2.4.3): it is not sent again.
    ReceiverError,
}

/// A SET in the outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfOutboxEntry {
    pub(crate) id: u64,
    /// The stream the SET is for.
    pub stream_id: String,
    /// How it is delivered.
    pub delivery: SsfDeliveryMethod,
    /// The `jti` of the SET.
    pub jti: String,
    /// The event type of the SET.
    pub event_type: String,
    /// The SET, signed.
    pub set: String,
    /// What became of it.
    pub status: SsfOutboxStatus,
    /// How often a push of it failed.
    pub attempts: u32,
    /// When it is pushed next, `None` for at once.
    pub next_attempt_at: Option<SystemTime>,
    /// Why the last attempt failed, or why it was given up.
    pub last_error: Option<String>,
    /// Why it was given up.
    pub dead_letter_cause: Option<SsfDeadLetterCause>,
    /// The generation of the stream its publisher read, see
    /// [`SsfEventStream::generation`](crate::SsfEventStream::generation).
    pub generation: u64,
    /// When it was queued.
    pub queued_at: SystemTime,
    /// When it was delivered or given up.
    pub settled_at: Option<SystemTime>,
}

impl SsfOutboxEntry {
    fn waits(&self) -> bool {
        matches!(self.status, SsfOutboxStatus::Pending | SsfOutboxStatus::Held)
    }
}

/// The outbox, in memory: gone with the process.
#[derive(Default)]
pub(crate) struct Outbox {
    entries: Mutex<Entries>,
}

#[derive(Default)]
struct Entries {
    /// In the order they were queued in.
    entries: Vec<SsfOutboxEntry>,
    next_id: u64,
}

impl Outbox {
    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queues a SET unless its stream has one with that `jti`, whatever became of it. Returns
    /// whether it was queued.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enqueue_if_absent(
        &self,
        stream_id: &str,
        delivery: SsfDeliveryMethod,
        jti: &str,
        event_type: &str,
        set: String,
        due: bool,
        generation: u64,
        now: SystemTime,
    ) -> bool {
        let mut outbox = self.lock();
        if outbox
            .entries
            .iter()
            .any(|entry| entry.stream_id == stream_id && entry.jti == jti)
        {
            return false;
        }
        outbox.next_id += 1;
        let id = outbox.next_id;
        outbox.entries.push(SsfOutboxEntry {
            id,
            stream_id: stream_id.to_owned(),
            delivery,
            jti: jti.to_owned(),
            event_type: event_type.to_owned(),
            set,
            status: if due {
                SsfOutboxStatus::Pending
            } else {
                SsfOutboxStatus::Held
            },
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
            dead_letter_cause: None,
            generation,
            queued_at: now,
            settled_at: None,
        });
        true
    }

    pub(crate) fn has(&self, stream_id: &str, jti: &str) -> bool {
        self.lock()
            .entries
            .iter()
            .any(|entry| entry.stream_id == stream_id && entry.jti == jti)
    }

    pub(crate) fn entries(&self, stream_id: &str) -> Vec<SsfOutboxEntry> {
        self.lock()
            .entries
            .iter()
            .filter(|entry| entry.stream_id == stream_id)
            .cloned()
            .collect()
    }

    /// The SETs of a stream the receiver acknowledged become delivered. Returns how many.
    pub(crate) fn acknowledge(&self, stream_id: &str, jtis: &[String], now: SystemTime) -> usize {
        let mut settled = 0;
        for entry in &mut self.lock().entries {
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
    }

    /// The SETs of a stream the receiver reported an error for are given up. Returns them.
    pub(crate) fn reject(
        &self,
        stream_id: &str,
        reasons: &HashMap<String, String>,
        now: SystemTime,
    ) -> Vec<SsfOutboxEntry> {
        let mut refused = Vec::new();
        for entry in &mut self.lock().entries {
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
    }

    /// The SETs of a stream that wait to be fetched, the oldest first.
    pub(crate) fn pending_polls(&self, stream_id: &str, limit: usize) -> Vec<SsfOutboxEntry> {
        self.lock()
            .entries
            .iter()
            .filter(|entry| {
                entry.stream_id == stream_id
                    && entry.delivery == SsfDeliveryMethod::Poll
                    && entry.status == SsfOutboxStatus::Pending
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub(crate) fn count_pending_polls(&self, stream_id: &str) -> usize {
        self.pending_polls(stream_id, usize::MAX).len()
    }

    /// The SETs that are due to be pushed, the oldest first.
    pub(crate) fn due_pushes(&self, now: SystemTime, limit: usize) -> Vec<SsfOutboxEntry> {
        self.lock()
            .entries
            .iter()
            .filter(|entry| {
                entry.delivery == SsfDeliveryMethod::Push
                    && entry.status == SsfOutboxStatus::Pending
                    && entry.next_attempt_at.is_none_or(|at| at <= now)
            })
            .take(limit)
            .cloned()
            .collect()
    }

    /// Changes an entry that still waits; one that was settled or dropped meanwhile is left.
    pub(crate) fn update(&self, id: u64, change: impl FnOnce(&mut SsfOutboxEntry)) {
        if let Some(entry) = self
            .lock()
            .entries
            .iter_mut()
            .find(|entry| entry.id == id && entry.waits())
        {
            change(entry);
        }
    }

    pub(crate) fn delete(&self, ids: &[u64]) {
        self.lock().entries.retain(|entry| !ids.contains(&entry.id));
    }

    /// What waits for a paused stream is held, but for the given event types.
    pub(crate) fn hold(&self, stream_id: &str, except: &[&str]) {
        for entry in &mut self.lock().entries {
            if entry.stream_id == stream_id
                && entry.status == SsfOutboxStatus::Pending
                && !except.contains(&entry.event_type.as_str())
            {
                entry.status = SsfOutboxStatus::Held;
            }
        }
    }

    /// What was held for a stream is due again.
    pub(crate) fn release(&self, stream_id: &str) {
        for entry in &mut self.lock().entries {
            if entry.stream_id == stream_id && entry.status == SsfOutboxStatus::Held {
                entry.status = SsfOutboxStatus::Pending;
            }
        }
    }

    /// What waits for a stream is dropped, but for the given event types.
    pub(crate) fn discard_queued(&self, stream_id: &str, except: &[&str]) {
        self.lock().entries.retain(|entry| {
            !(entry.stream_id == stream_id && entry.waits() && !except.contains(&entry.event_type.as_str()))
        });
    }

    /// What waits for a stream goes the way the stream is delivered now.
    pub(crate) fn change_delivery(&self, stream_id: &str, delivery: SsfDeliveryMethod) {
        for entry in &mut self.lock().entries {
            if entry.stream_id == stream_id && entry.waits() && entry.delivery != delivery {
                entry.delivery = delivery;
                entry.attempts = 0;
                entry.next_attempt_at = None;
            }
        }
    }

    /// Gives up what waited too long and forgets what was settled long enough ago.
    pub(crate) fn tidy(&self, settings: &SsfOutboxSettings, now: SystemTime) {
        let older = |since: SystemTime, age| now.duration_since(since).is_ok_and(|waited| waited > age);
        let mut outbox = self.lock();
        for entry in &mut outbox.entries {
            if entry.waits() && older(entry.queued_at, settings.pending_max_age) {
                entry.status = SsfOutboxStatus::DeadLetter;
                entry.dead_letter_cause = Some(SsfDeadLetterCause::PendingMaxAge);
                entry.settled_at = Some(now);
            }
        }
        outbox.entries.retain(|entry| match (entry.status, entry.settled_at) {
            (SsfOutboxStatus::Delivered, Some(at)) => !older(at, settings.delivered_retention),
            (SsfOutboxStatus::DeadLetter, Some(at)) => !older(at, settings.dead_letter_retention),
            _ => true,
        });
    }
}
