//! What an event does: actions by event type.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use easyssf_core::{SsfAnyEvent, SsfEvent, event_types};

use super::{SsfEventContext, SsfEventHandler};
use crate::BoxError;

/// What the receiver does with an event: an action has a name a configuration maps event types
/// to (`event-actions`), and is applied to every event of those types by an
/// [`SsfEventActionHandler`]. `log` is [`SsfLoggingEventAction`]; an application adds its own.
///
/// An action is called once for each event of its types, is idempotent, and has the SET
/// delivered again when it fails. A handler that acts on users, sessions or tokens checks
/// [`SsfEventContext::subject_issuers`] before it acts.
#[async_trait]
pub trait SsfEventAction: Send + Sync + 'static {
    /// The name a configuration refers to the action by, in lower case with hyphens.
    fn name(&self) -> &str;

    /// Applies the action to an event of a SET.
    async fn apply(&self, event: &SsfAnyEvent, context: &SsfEventContext) -> Result<(), BoxError>;
}

#[async_trait]
impl<T: SsfEventAction> SsfEventAction for Arc<T> {
    fn name(&self) -> &str {
        (**self).name()
    }

    async fn apply(&self, event: &SsfAnyEvent, context: &SsfEventContext) -> Result<(), BoxError> {
        (**self).apply(event, context).await
    }
}

#[async_trait]
impl SsfEventAction for Arc<dyn SsfEventAction> {
    fn name(&self) -> &str {
        (**self).name()
    }

    async fn apply(&self, event: &SsfAnyEvent, context: &SsfEventContext) -> Result<(), BoxError> {
        (**self).apply(event, context).await
    }
}

/// The action `log`: logs an event with its subject and changes nothing, in any application. To
/// see what a transmitter sends before acting on it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SsfLoggingEventAction;

impl SsfLoggingEventAction {
    /// The name of the action.
    pub const NAME: &'static str = "log";
}

#[async_trait]
impl SsfEventAction for SsfLoggingEventAction {
    fn name(&self) -> &str {
        Self::NAME
    }

    async fn apply(&self, event: &SsfAnyEvent, context: &SsfEventContext) -> Result<(), BoxError> {
        tracing::info!(
            event = event_types::alias_of(event.event_type()),
            jti = context.event_token().jti(),
            subject = crate::session::describe(&context.subject_for(event.event_type())),
            "event logged by the action '{}'",
            Self::NAME
        );
        Ok(())
    }
}

/// A configuration maps something to an action that is no event type. It names the entry, so
/// that an integration can say which of its settings is wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("'{event_type}' is no event type: neither the URI of one nor an alias")]
pub struct SsfUnknownEventTypeError {
    event_type: String,
    action: String,
}

impl SsfUnknownEventTypeError {
    /// The key of the entry, as the configuration has it.
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// The action the entry maps it to, as the configuration has it.
    pub fn action(&self) -> &str {
        &self.action
    }
}

/// Applies to every event of a SET the [action](SsfEventAction) its type is mapped to; an event
/// of a type without an action is left to the other handlers.
pub struct SsfEventActionHandler {
    actions: HashMap<String, Arc<dyn SsfEventAction>>,
}

impl SsfEventActionHandler {
    /// A handler with the action of each event type (alias or URI).
    pub fn new<I, S>(actions: I) -> Self
    where
        I: IntoIterator<Item = (S, Arc<dyn SsfEventAction>)>,
        S: AsRef<str>,
    {
        Self {
            actions: actions
                .into_iter()
                .map(|(event_type, action)| (event_types::resolve(event_type.as_ref()), action))
                .collect(),
        }
    }

    /// Whether no event type has an action.
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Reads what a configuration maps event types to: the event types by their URI and the
    /// names of the actions as actions have them, in lower case with hyphens (`LOGOUT_USER` is
    /// `logout-user`). An event type is named by its URI or alias, and an alias is found whatever
    /// its case is, as a configuration does not always keep it, an environment variable for
    /// instance ([`event_types::resolve_name`]). Where two entries name one event type, the one
    /// in another case than the alias is written in goes before the one that writes it as it is,
    /// a default for instance, and otherwise the later one. An entry without an action is left
    /// out.
    ///
    /// Returns the name of the action of each event type URI, in the order of the configuration:
    /// an event type keeps the place of its first entry, whichever entry says what it does. An
    /// action that does nothing, `ignore`, is an entry like any other, for the integration to
    /// take out.
    ///
    /// # Errors
    ///
    /// If a key is no event type, neither a URI nor an alias, so that a mapping for nothing is
    /// noticed.
    pub fn resolve_action_names<'a, I>(configured: I) -> Result<Vec<(String, String)>, SsfUnknownEventTypeError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut resolved: Vec<(String, String)> = Vec::new();
        // what is written in another case came from where the case is not kept, the
        // environment, which is to win over a file and over the defaults
        let mut in_another_case: HashSet<String> = HashSet::new();
        for (event_type, action) in configured {
            let Some(uri) = event_types::resolve_name(event_type) else {
                return Err(SsfUnknownEventTypeError {
                    event_type: event_type.to_owned(),
                    action: action.to_owned(),
                });
            };
            if action.trim().is_empty() {
                continue;
            }
            let as_written = uri == event_types::resolve(event_type);
            if as_written && in_another_case.contains(&uri) {
                continue;
            }
            if !as_written {
                in_another_case.insert(uri.clone());
            }
            let name = action.trim().to_lowercase().replace('_', "-");
            match resolved.iter_mut().find(|(known, _)| *known == uri) {
                Some(entry) => entry.1 = name,
                None => resolved.push((uri, name)),
            }
        }
        Ok(resolved)
    }
}

impl SsfEventHandler for SsfEventActionHandler {
    async fn handle(&self, context: SsfEventContext) -> Result<(), BoxError> {
        for event in context.events() {
            if let Some(action) = self.actions.get(event.event_type()) {
                action.apply(&event, &context).await?;
            }
        }
        Ok(())
    }
}
