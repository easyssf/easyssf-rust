//! What only one instance of an application may do at a time, and what keeps the secrets a
//! transmitter is handed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use easyssf_core::BoxError;

/// A lock that the instances of an application share, for what only one of them may do at a
/// time: changing the streams of a transmitter, so that the rules that hold across the streams
/// of a receiver, how many it has, are checked against streams nobody else is changing.
///
/// Where several instances work on one database the lock has to be the database's or the
/// cluster's: a row with a lease (`SqlSsfTransmitterLock` of `easyssf-transmitter-sqlx`), an
/// advisory lock, or the scheduler lock an application has already.
/// [`SsfLocalTransmitterLock`] is for one process.
#[async_trait]
pub trait SsfTransmitterLock: Send + Sync + 'static {
    /// Takes the lock if nobody has it, and says whether the caller has it now. `name` is what
    /// is locked, `holder` who asks, and the same holder may take a lock again that it has;
    /// after `lease` the lock is free again whatever became of its holder.
    async fn try_acquire(&self, name: &str, holder: &str, lease: Duration) -> Result<bool, BoxError>;

    /// Gives the lock back, if the holder still has it.
    async fn release(&self, name: &str, holder: &str) -> Result<(), BoxError>;
}

#[async_trait]
impl<T: SsfTransmitterLock> SsfTransmitterLock for Arc<T> {
    async fn try_acquire(&self, name: &str, holder: &str, lease: Duration) -> Result<bool, BoxError> {
        (**self).try_acquire(name, holder, lease).await
    }

    async fn release(&self, name: &str, holder: &str) -> Result<(), BoxError> {
        (**self).release(name, holder).await
    }
}

#[async_trait]
impl SsfTransmitterLock for Arc<dyn SsfTransmitterLock> {
    async fn try_acquire(&self, name: &str, holder: &str, lease: Duration) -> Result<bool, BoxError> {
        (**self).try_acquire(name, holder, lease).await
    }

    async fn release(&self, name: &str, holder: &str) -> Result<(), BoxError> {
        (**self).release(name, holder).await
    }
}

/// The name of the lock the streams of the transmitter with that issuer are changed under.
pub fn streams_lock_of(issuer: &str) -> String {
    format!("easyssf-streams:{issuer}")
}

/// [`SsfTransmitterLock`] within one process, which is all a transmitter that keeps its state in
/// memory needs. It has no lease: a holder in the same process does not go away without giving
/// the lock back.
#[derive(Default)]
pub struct SsfLocalTransmitterLock {
    holders: Mutex<HashMap<String, String>>,
}

impl SsfLocalTransmitterLock {
    /// A lock nobody has.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SsfTransmitterLock for SsfLocalTransmitterLock {
    async fn try_acquire(&self, name: &str, holder: &str, _lease: Duration) -> Result<bool, BoxError> {
        let mut holders = self.holders.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(holders.entry(name.to_owned()).or_insert_with(|| holder.to_owned()) == holder)
    }

    async fn release(&self, name: &str, holder: &str) -> Result<(), BoxError> {
        let mut holders = self.holders.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if holders.get(name).is_some_and(|known| known == holder) {
            holders.remove(name);
        }
        Ok(())
    }
}

/// What a secret belongs to: the stream of a receiver of a transmitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsfSecretContext<'a> {
    /// The issuer of the transmitter.
    pub issuer: &'a str,
    /// The name of the receiver of the stream.
    pub receiver: &'a str,
    /// The identifier of the stream.
    pub stream_id: &'a str,
}

/// Keeps the secrets a transmitter is handed away from where it keeps its streams. The one
/// secret there is so far is the `authorization_header` a receiver wants on the pushes to its
/// stream (RFC 8935, section 2): a credential the transmitter has to send again and again, so it
/// cannot keep a hash of it.
///
/// A stream is stored with what [`store`](Self::store) returns in the place of the secret, a
/// reference: the path of the secret in a vault, for example. The secret itself is asked for
/// with [`resolve`](Self::resolve) right before a push, and for nothing else: a receiver that
/// reads its stream is shown the reference. [`SsfPlainSecretStore`] is the default and keeps
/// the secret as its own reference, in clear text with the stream.
///
/// An error from `store` refuses the request of the receiver, one from `resolve` has the push
/// tried again later, and one from [`delete`](Self::delete) is logged.
#[async_trait]
pub trait SsfSecretStore: Send + Sync + 'static {
    /// Puts a secret away and returns what is kept with the stream in its place; the same
    /// reference as before if the secret of a stream is written to the same place again.
    async fn store(&self, context: SsfSecretContext<'_>, secret: &str) -> Result<String, BoxError>;

    /// The secret that [`store`](Self::store) returned the reference for.
    async fn resolve(&self, context: SsfSecretContext<'_>, reference: &str) -> Result<String, BoxError>;

    /// The secret is not needed any more: its stream was deleted, or got another one under
    /// another reference.
    async fn delete(&self, context: SsfSecretContext<'_>, reference: &str) -> Result<(), BoxError>;
}

#[async_trait]
impl<T: SsfSecretStore> SsfSecretStore for Arc<T> {
    async fn store(&self, context: SsfSecretContext<'_>, secret: &str) -> Result<String, BoxError> {
        (**self).store(context, secret).await
    }

    async fn resolve(&self, context: SsfSecretContext<'_>, reference: &str) -> Result<String, BoxError> {
        (**self).resolve(context, reference).await
    }

    async fn delete(&self, context: SsfSecretContext<'_>, reference: &str) -> Result<(), BoxError> {
        (**self).delete(context, reference).await
    }
}

/// [`SsfSecretStore`] that keeps nothing: a secret is its own reference and stays with the
/// stream, in clear text.
#[derive(Debug, Clone, Copy, Default)]
pub struct SsfPlainSecretStore;

#[async_trait]
impl SsfSecretStore for SsfPlainSecretStore {
    async fn store(&self, _context: SsfSecretContext<'_>, secret: &str) -> Result<String, BoxError> {
        Ok(secret.to_owned())
    }

    async fn resolve(&self, _context: SsfSecretContext<'_>, reference: &str) -> Result<String, BoxError> {
        Ok(reference.to_owned())
    }

    async fn delete(&self, _context: SsfSecretContext<'_>, _reference: &str) -> Result<(), BoxError> {
        Ok(())
    }
}
