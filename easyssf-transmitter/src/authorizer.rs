//! Whether whoever calls may do an operation on a transmitter (`SsfTransmitterAuthorizer` of the
//! Java library).

use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;

/// What whoever operates a transmitter does with it, as opposed to what a receiver does with its
/// own stream: an operation is an action on a kind of thing, and is asked of an
/// [`SsfTransmitterAuthorizer`] before it is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SsfTransmitterOperation {
    /// Looking at streams: all of a transmitter, or one.
    StreamRead,
    /// Pausing, disabling or enabling a stream (SSF 1.0, section 8.1.2).
    StreamStatus,
    /// Deleting a stream.
    StreamDelete,
    /// Sending a verification event its receiver did not ask for (SSF 1.0, section 8.1.4.1).
    StreamVerify,
    /// Pausing, disabling or deleting the streams whose receiver was not seen for the inactivity
    /// timeout, ahead of the transmitter doing so by itself.
    StreamExpire,
    /// Looking at the outbox: counts, and entries.
    OutboxRead,
    /// Queueing entries anew that were given up or delivered.
    OutboxRetry,
    /// Removing entries of the outbox for good.
    OutboxDelete,
}

impl SsfTransmitterOperation {
    /// Every operation.
    pub const ALL: [Self; 8] = [
        Self::StreamRead,
        Self::StreamStatus,
        Self::StreamDelete,
        Self::StreamVerify,
        Self::StreamExpire,
        Self::OutboxRead,
        Self::OutboxRetry,
        Self::OutboxDelete,
    ];

    /// The kind of thing the operation is about: `stream` or `outbox`.
    pub fn resource(self) -> &'static str {
        match self {
            Self::OutboxRead | Self::OutboxRetry | Self::OutboxDelete => "outbox",
            _ => "stream",
        }
    }

    /// What is done with it: `read`, `delete`, ...
    pub fn action(self) -> &'static str {
        match self {
            Self::StreamRead | Self::OutboxRead => "read",
            Self::StreamStatus => "status",
            Self::StreamDelete | Self::OutboxDelete => "delete",
            Self::StreamVerify => "verify",
            Self::StreamExpire => "expire",
            Self::OutboxRetry => "retry",
        }
    }

    /// The two as one name, `stream:delete`: what a permission or a role of an application is
    /// made of.
    pub fn value(self) -> String {
        format!("{}:{}", self.resource(), self.action())
    }

    /// Whether the operation changes nothing.
    pub fn is_read(self) -> bool {
        self.action() == "read"
    }
}

/// What an operation is done to. A member is `None` where the operation is about more than one
/// of its kind: looking at all streams of a transmitter names no receiver and no stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfTransmitterAuthorizerContext {
    /// The issuer of the transmitter, which is the tenant where an application has several.
    pub issuer: String,
    /// The name of the receiver the stream or the entry belongs to.
    pub receiver: Option<String>,
    /// The identifier of the stream.
    pub stream_id: Option<String>,
}

/// Whoever calls may not do an operation on a transmitter, as its [`SsfTransmitterAuthorizer`]
/// says.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct SsfAccessDenied {
    operation: SsfTransmitterOperation,
    message: String,
}

impl SsfAccessDenied {
    /// The operation is refused, with a message for the caller.
    pub fn new(operation: SsfTransmitterOperation, message: impl Into<String>) -> Self {
        Self {
            operation,
            message: message.into(),
        }
    }

    /// The operation that was refused.
    pub fn operation(&self) -> SsfTransmitterOperation {
        self.operation
    }

    pub(crate) fn into_message(self) -> String {
        self.message
    }
}

/// Says whether whoever calls may do an operation on a transmitter: asked by what the
/// application operates a transmitter with, the streams of all receivers
/// ([`SsfTransmitter::event_streams`](crate::SsfTransmitter::event_streams) and what is next to
/// it) and [`SsfOutboxAdministration`](crate::SsfOutboxAdministration), before anything is done
/// or returned. Not asked for what a receiver does with its own stream, which its
/// [`SsfReceiverAuthenticator`](crate::SsfReceiverAuthenticator) decides, nor for what a
/// transmitter does by itself.
///
/// The caller is not handed over: an implementation reads it from where the application keeps
/// it for the request it serves, a `tokio::task_local!` that its middleware sets for instance,
/// and maps the operation to what the application checks, a role or a permission
/// ([`SsfTransmitterOperation::value`], `stream:delete`).
///
/// A transmitter without an authorizer allows everything: an application that calls the
/// administration from its own code only needs no check.
#[async_trait]
pub trait SsfTransmitterAuthorizer: Send + Sync + 'static {
    /// Returns if the caller may do the operation, and an [`SsfAccessDenied`] if it may not:
    /// the call is refused with
    /// [`SsfTransmitterErrorReason::AccessDenied`](crate::SsfTransmitterErrorReason::AccessDenied)
    /// then, and nothing is done or returned.
    async fn authorize(
        &self,
        operation: SsfTransmitterOperation,
        context: &SsfTransmitterAuthorizerContext,
    ) -> Result<(), SsfAccessDenied>;
}

#[async_trait]
impl<T: SsfTransmitterAuthorizer> SsfTransmitterAuthorizer for Arc<T> {
    async fn authorize(
        &self,
        operation: SsfTransmitterOperation,
        context: &SsfTransmitterAuthorizerContext,
    ) -> Result<(), SsfAccessDenied> {
        (**self).authorize(operation, context).await
    }
}

#[async_trait]
impl SsfTransmitterAuthorizer for Arc<dyn SsfTransmitterAuthorizer> {
    async fn authorize(
        &self,
        operation: SsfTransmitterOperation,
        context: &SsfTransmitterAuthorizerContext,
    ) -> Result<(), SsfAccessDenied> {
        (**self).authorize(operation, context).await
    }
}

tokio::task_local! {
    /// Set while the task runs something of the application itself.
    static SYSTEM: ();
}

/// Whether the current task runs something of the application itself.
pub(crate) fn is_system() -> bool {
    SYSTEM.try_with(|_| ()).is_ok()
}

/// Runs something as the application itself and not for a caller: a job that tidies up, a
/// listener of the application. No [`SsfTransmitterAuthorizer`] is asked for what the future does
/// on this task; what it hands to another task (`tokio::spawn`) is checked there.
pub async fn as_system<F: Future>(action: F) -> F::Output {
    SYSTEM.scope((), action).await
}
