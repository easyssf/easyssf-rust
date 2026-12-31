//! A stream as the transmitter keeps it.

use std::time::SystemTime;

use easyssf_core::stream::{SsfStreamConfiguration, SsfStreamRequest, SsfStreamState, SsfStreamStatus};
use url::Url;

/// A stream of a receiver as the transmitter keeps it: the configuration it returns, what the
/// receiver supplied, with the `Authorization` header of its pushes, and its status.
///
/// A value is the stream as it was when it was read. Whoever acts on it later, a publisher that
/// queues a SET for it, is told apart from one that read it after a change by its
/// [generation](Self::generation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfEventStream {
    pub(crate) receiver: String,
    pub(crate) configuration: SsfStreamConfiguration,
    pub(crate) request: SsfStreamRequest,
    pub(crate) status: SsfStreamStatus,
    pub(crate) generation: u64,
    pub(crate) created_at: SystemTime,
    pub(crate) updated_at: SystemTime,
    pub(crate) verification_requested_at: Option<SystemTime>,
    pub(crate) last_activity_at: SystemTime,
}

impl SsfEventStream {
    /// A stream as a store kept it: the receiver it is of, the configuration the transmitter
    /// returns, what the receiver supplied, its status, how often it was disabled, when it was
    /// created and last changed, and when its receiver last asked for a verification.
    #[allow(clippy::too_many_arguments)]
    pub fn of(
        receiver: &str,
        configuration: SsfStreamConfiguration,
        request: SsfStreamRequest,
        status: SsfStreamStatus,
        generation: u64,
        created_at: SystemTime,
        updated_at: SystemTime,
        verification_requested_at: Option<SystemTime>,
    ) -> Self {
        Self {
            receiver: receiver.to_owned(),
            configuration,
            request,
            status,
            generation,
            created_at,
            updated_at,
            verification_requested_at,
            last_activity_at: created_at,
        }
    }

    /// The stream with the time its receiver was last seen, in place of when it was created.
    pub fn with_last_activity_at(mut self, last_activity_at: SystemTime) -> Self {
        self.last_activity_at = last_activity_at;
        self
    }

    /// When the receiver of the stream was last seen: it polled, or it called the stream
    /// management API for the stream. What an inactivity timeout counts from (SSF 1.0, section
    /// 8.1.1); when the stream was created, until then. It is not written with every request,
    /// see [`SsfStreamStore::touch`](crate::SsfStreamStore::touch).
    pub fn last_activity_at(&self) -> SystemTime {
        self.last_activity_at
    }

    /// When the receiver last asked for a verification that was sent, for
    /// [`min_verification_interval`](crate::SsfTransmitterSettings::min_verification_interval).
    pub fn verification_requested_at(&self) -> Option<SystemTime> {
        self.verification_requested_at
    }

    /// The identifier of the stream.
    pub fn stream_id(&self) -> &str {
        self.configuration.stream_id().unwrap_or_default()
    }

    /// The name of the receiver the stream belongs to.
    pub fn receiver(&self) -> &str {
        &self.receiver
    }

    /// The configuration as the transmitter returns it, without the `Authorization` header.
    pub fn configuration(&self) -> &SsfStreamConfiguration {
        &self.configuration
    }

    /// What the receiver supplied, with the `Authorization` header of its pushes.
    pub fn request(&self) -> &SsfStreamRequest {
        &self.request
    }

    /// The status of the stream.
    pub fn status(&self) -> &SsfStreamStatus {
        &self.status
    }

    /// The status as one of the three states of SSF 1.0, section 8.1.2.
    pub fn state(&self) -> SsfStreamState {
        self.status.state().unwrap_or(SsfStreamState::Disabled)
    }

    /// Whether the stream transmits events.
    pub fn is_enabled(&self) -> bool {
        self.state() == SsfStreamState::Enabled
    }

    /// Whether the stream holds its events back.
    pub fn is_paused(&self) -> bool {
        self.state() == SsfStreamState::Paused
    }

    /// Whether the stream transmits no events and holds none.
    pub fn is_disabled(&self) -> bool {
        self.state() == SsfStreamState::Disabled
    }

    /// Whether the transmitter pushes the SETs of the stream; the receiver polls them otherwise.
    pub fn is_push(&self) -> bool {
        self.request
            .requested_delivery()
            .is_some_and(|delivery| delivery.is_push())
    }

    /// How often the stream was disabled. A SET is queued with the generation of the stream its
    /// publisher read, and a SET of an earlier generation than its stream has is not delivered:
    /// a disabled stream keeps nothing for later (SSF 1.0, section 8.1.2), also not what a
    /// publisher queues that read the stream before it was disabled.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// When the stream was created.
    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }

    /// When the stream was last changed: its configuration or its status.
    pub fn updated_at(&self) -> SystemTime {
        self.updated_at
    }

    /// The endpoint the SETs are pushed to, with the text the receiver named it by; `None` for a
    /// stream that is polled.
    pub(crate) fn push_endpoint(&self) -> Option<(Url, String)> {
        let delivery = self
            .request
            .requested_delivery()
            .filter(|delivery| delivery.is_push())?;
        let url = delivery.endpoint_url()?.clone();
        let as_sent = delivery.claims().get("endpoint_url")?.as_str()?.to_owned();
        Some((url, as_sent))
    }

    /// The `Authorization` header the receiver wants on its pushes, a secret.
    pub(crate) fn push_authorization_header(&self) -> Option<&str> {
        self.request.requested_delivery()?.authorization_header()
    }
}
