//! The SETs that wait for delivery and what became of them.

use std::time::SystemTime;

use easyssf_core::SsfDeliveryMethod;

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
    /// What the outbox knows the entry by.
    pub id: String,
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
    /// What a tracer wants kept with the SET, to link its push to the moment it was queued:
    /// the headers of W3C Trace Context for most. Empty if nothing is traced, see
    /// [`SsfTransmitterObservations::queued`](crate::SsfTransmitterObservations::queued).
    pub carried: std::collections::BTreeMap<String, String>,
    /// What whoever took the SET to push it holds it by, see
    /// [`SsfOutboxStore::claim_due_pushes`](crate::SsfOutboxStore::claim_due_pushes); `None` for
    /// a SET nobody took. It is not the entry's own: a store sets it and nobody else does.
    pub claim: Option<String>,
    /// When it was queued.
    pub queued_at: SystemTime,
    /// When it was delivered or given up.
    pub settled_at: Option<SystemTime>,
}

impl SsfOutboxEntry {
    /// Whether the SET still waits, to be delivered or for its stream to be enabled again.
    pub fn waits(&self) -> bool {
        matches!(self.status, SsfOutboxStatus::Pending | SsfOutboxStatus::Held)
    }

    /// Makes an entry that was given up or delivered one that was just queued: due, with all
    /// its attempts before it.
    pub fn requeue(&mut self) {
        self.status = SsfOutboxStatus::Pending;
        self.attempts = 0;
        self.next_attempt_at = None;
        self.last_error = None;
        self.dead_letter_cause = None;
        self.settled_at = None;
        self.claim = None;
    }
}

/// What became of a push, for the entry of the SET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsfOutboxUpdate {
    /// The receiver accepted it.
    Delivered {
        /// When.
        at: SystemTime,
    },
    /// It is not sent again.
    GivenUp {
        /// Why.
        cause: SsfDeadLetterCause,
        /// What the last attempt failed with.
        reason: String,
        /// How often a push of it failed by now.
        attempts: u32,
        /// When.
        at: SystemTime,
    },
    /// Its stream is paused: it waits until the stream is enabled.
    Held,
    /// It is tried again.
    Retry {
        /// How often a push of it failed by now.
        attempts: u32,
        /// When it is pushed next.
        next_attempt_at: SystemTime,
        /// Why it was not delivered this time.
        error: String,
    },
}

impl SsfOutboxUpdate {
    /// Makes the entry what the update says, and nobody's: whoever had it said what became of
    /// it.
    pub fn apply(&self, entry: &mut SsfOutboxEntry) {
        entry.claim = None;
        match self {
            Self::Delivered { at } => {
                entry.status = SsfOutboxStatus::Delivered;
                entry.settled_at = Some(*at);
                entry.last_error = None;
            }
            Self::GivenUp {
                cause,
                reason,
                attempts,
                at,
            } => {
                entry.status = SsfOutboxStatus::DeadLetter;
                entry.dead_letter_cause = Some(*cause);
                entry.last_error = Some(reason.clone());
                entry.attempts = *attempts;
                entry.settled_at = Some(*at);
            }
            Self::Held => entry.status = SsfOutboxStatus::Held,
            Self::Retry {
                attempts,
                next_attempt_at,
                error,
            } => {
                entry.attempts = *attempts;
                entry.next_attempt_at = Some(*next_attempt_at);
                entry.last_error = Some(error.clone());
            }
        }
    }
}

impl SsfOutboxStatus {
    /// The name a store keeps the status by.
    pub fn value(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Held => "HELD",
            Self::Delivered => "DELIVERED",
            Self::DeadLetter => "DEAD_LETTER",
        }
    }

    /// The status of a name a store kept, `None` for any other text.
    pub fn from_value(value: &str) -> Option<Self> {
        [Self::Pending, Self::Held, Self::Delivered, Self::DeadLetter]
            .into_iter()
            .find(|status| status.value() == value)
    }
}

impl SsfDeadLetterCause {
    /// The name a store keeps the cause by.
    pub fn value(self) -> &'static str {
        match self {
            Self::AttemptsExhausted => "ATTEMPTS_EXHAUSTED",
            Self::Refused => "REFUSED",
            Self::Orphaned => "ORPHANED",
            Self::PendingMaxAge => "PENDING_MAX_AGE",
            Self::ReceiverError => "RECEIVER_ERROR",
        }
    }

    /// The cause of a name a store kept, `None` for any other text.
    pub fn from_value(value: &str) -> Option<Self> {
        [
            Self::AttemptsExhausted,
            Self::Refused,
            Self::Orphaned,
            Self::PendingMaxAge,
            Self::ReceiverError,
        ]
        .into_iter()
        .find(|cause| cause.value() == value)
    }
}
