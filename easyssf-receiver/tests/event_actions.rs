//! `SsfEventActionHandlerTests` and the typed event tests of `SsfEventContextTests` of the Java
//! library, and the event actions of a configured receiver.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use easyssf_core::caep::SsfCaepEvent;
use easyssf_core::stream::SsfStreamEvent;
use easyssf_core::{SsfAnyEvent, SsfDeliveryMethod, SsfEvent, SsfEventToken, SsfGenericEvent, SsfSubject, event_types};
use easyssf_receiver::config::SsfReceiverConfig;
use easyssf_receiver::event::{
    SsfEventAction, SsfEventActionHandler, SsfEventContext, SsfEventHandler, SsfLoggingEventAction, for_events,
};
use easyssf_receiver::session::SsfSessionTerminator;
use easyssf_receiver::{BoxError, SsfReceiver};
use easyssf_test::TestTransmitter;
use easyssf_test::subjects::{complex, iss_sub, opaque};
use serde_json::{Value, json};

fn context(events: Value) -> SsfEventContext {
    let claims = json!({ "iss": "https://idp.example", "jti": "jti-1", "iat": 1, "events": events });
    SsfEventContext::new(
        SsfEventToken::from_claims(claims.as_object().unwrap().clone()).unwrap(),
        SsfDeliveryMethod::Push,
    )
}

fn resolved(configured: &[(&str, &str)]) -> Vec<(String, String)> {
    SsfEventActionHandler::resolve_action_names(configured.iter().copied()).unwrap()
}

fn entries(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(event_type, action)| ((*event_type).to_owned(), (*action).to_owned()))
        .collect()
}

#[test]
fn key_that_is_no_event_type_is_refused_and_named() {
    let error = SsfEventActionHandler::resolve_action_names([("CaepSessionRevokd", "ignore")]).unwrap_err();
    assert!(error.to_string().contains("CaepSessionRevokd"));
    assert_eq!(error.event_type(), "CaepSessionRevokd");
    assert_eq!(error.action(), "ignore");
}

#[test]
fn event_types_are_by_uri_and_actions_in_lower_case_with_hyphens() {
    assert_eq!(
        resolved(&[
            ("CaepSessionRevoked", " LOGOUT_USER "),
            (event_types::CAEP_CREDENTIAL_CHANGE, "Lock-Account"),
            ("RiscAccountDisabled", " "),
        ]),
        entries(&[
            (event_types::CAEP_SESSION_REVOKED, "logout-user"),
            (event_types::CAEP_CREDENTIAL_CHANGE, "lock-account"),
        ])
    );
}

#[test]
fn entry_in_another_case_goes_before_the_one_that_writes_the_alias_as_it_is() {
    // as an environment variable has it, next to a default
    assert_eq!(
        resolved(&[
            ("caepsessionrevoked", "ignore"),
            ("CaepSessionRevoked", "terminate-session")
        ]),
        entries(&[(event_types::CAEP_SESSION_REVOKED, "ignore")])
    );
    // and the later one of two that are written alike
    assert_eq!(
        resolved(&[
            ("CaepSessionRevoked", "terminate-session"),
            (event_types::CAEP_SESSION_REVOKED, "log")
        ]),
        entries(&[(event_types::CAEP_SESSION_REVOKED, "log")])
    );
}

#[test]
fn event_type_keeps_the_place_of_its_first_entry_whichever_entry_says_what_it_does() {
    assert_eq!(
        resolved(&[
            ("caepsessionrevoked", "ignore"),
            ("RiscAccountDisabled", "logout-user"),
            ("urn:example:custom", "log"),
            ("CaepSessionRevoked", "terminate-session"),
        ]),
        entries(&[
            (event_types::CAEP_SESSION_REVOKED, "ignore"),
            (event_types::RISC_ACCOUNT_DISABLED, "logout-user"),
            ("urn:example:custom", "log"),
        ])
    );
    // and where the entry in another case comes later, as with a default before it
    assert_eq!(
        resolved(&[
            ("CaepSessionRevoked", "terminate-session"),
            ("RiscAccountDisabled", "logout-user"),
            ("caepsessionrevoked", "ignore"),
        ]),
        entries(&[
            (event_types::CAEP_SESSION_REVOKED, "ignore"),
            (event_types::RISC_ACCOUNT_DISABLED, "logout-user"),
        ])
    );
}

#[test]
fn events_are_of_the_type_of_their_family() {
    let vendor_type = "https://schemas.example.org/event-type/widget-replaced";
    let context = context(json!({
        event_types::CAEP_SESSION_REVOKED: { "initiating_entity": "admin" },
        event_types::RISC_ACCOUNT_DISABLED: { "reason": "hijacking" },
        event_types::SSF_STREAM_VERIFICATION: { "state": "abc" },
        vendor_type: { "widget": "w-1" }
    }));
    let events = context.events();
    assert_eq!(
        events.iter().map(SsfEvent::event_type).collect::<Vec<_>>(),
        [
            event_types::CAEP_SESSION_REVOKED,
            event_types::RISC_ACCOUNT_DISABLED,
            event_types::SSF_STREAM_VERIFICATION,
            vendor_type
        ]
    );
    assert!(matches!(events[0], SsfAnyEvent::Caep(_)));
    assert!(matches!(events[1], SsfAnyEvent::Risc(_)));
    assert!(matches!(events[2], SsfAnyEvent::Stream(_)));
    // an event type without a model is still an event
    assert!(matches!(events[3], SsfAnyEvent::Generic(_)));
    assert_eq!(events[3].payload()["widget"], "w-1");

    let caep = context.events_of::<SsfCaepEvent>();
    assert_eq!(caep.len(), 1);
    assert_eq!(caep[0].initiating_entity().as_deref(), Some("admin"));
    assert_eq!(context.events_of::<SsfStreamEvent>()[0].state(), Some("abc"));
    assert_eq!(context.events_of::<SsfGenericEvent>().len(), 1);
    assert_eq!(context.events_of::<SsfAnyEvent>().len(), 4);
    let vendor_only = self::context(json!({ vendor_type: {} }));
    assert!(vendor_only.events_of::<SsfCaepEvent>().is_empty());
}

#[tokio::test]
async fn typed_handler_is_called_for_every_event_of_its_type_and_for_no_other() {
    let handled = Arc::new(Mutex::new(Vec::new()));
    let seen = handled.clone();
    let caep = for_events(move |event: SsfCaepEvent, context: SsfEventContext| {
        let seen = seen.clone();
        async move {
            seen.lock().unwrap().push(format!(
                "{} of {}",
                event.alias().unwrap_or_default(),
                context.idempotency_key()
            ));
            Ok(())
        }
    });
    caep.handle(context(json!({
        event_types::CAEP_SESSION_REVOKED: {},
        event_types::CAEP_CREDENTIAL_CHANGE: {},
        event_types::RISC_ACCOUNT_DISABLED: {}
    })))
    .await
    .unwrap();
    assert_eq!(
        *handled.lock().unwrap(),
        [
            "CaepSessionRevoked of https://idp.example::jti-1",
            "CaepCredentialChange of https://idp.example::jti-1"
        ]
    );
    handled.lock().unwrap().clear();
    caep.handle(context(json!({ event_types::RISC_ACCOUNT_DISABLED: {} })))
        .await
        .unwrap();
    assert!(handled.lock().unwrap().is_empty());
}

/// An action of the application that records what it was applied to.
#[derive(Clone)]
struct Recording {
    name: &'static str,
    applied: Arc<Mutex<Vec<String>>>,
    fails: bool,
}

impl Recording {
    fn named(name: &'static str) -> Self {
        Self {
            name,
            applied: Arc::default(),
            fails: false,
        }
    }

    fn applied(&self) -> Vec<String> {
        self.applied.lock().unwrap().clone()
    }
}

#[async_trait]
impl SsfEventAction for Recording {
    fn name(&self) -> &str {
        self.name
    }

    async fn apply(&self, event: &SsfAnyEvent, _context: &SsfEventContext) -> Result<(), BoxError> {
        if self.fails {
            return Err("the action failed".into());
        }
        self.applied
            .lock()
            .unwrap()
            .push(event_types::alias_of(event.event_type()));
        Ok(())
    }
}

#[tokio::test]
async fn action_is_applied_to_every_event_of_the_types_it_is_mapped_to() {
    let action = Recording::named("lock-account");
    let shared: Arc<dyn SsfEventAction> = Arc::new(action.clone());
    let handler = SsfEventActionHandler::new([
        ("CaepCredentialChange", shared.clone()),
        (event_types::RISC_ACCOUNT_DISABLED, shared),
        ("CaepSessionRevoked", Arc::new(SsfLoggingEventAction)),
    ]);
    handler
        .handle(context(json!({
            event_types::CAEP_SESSION_REVOKED: {},
            event_types::CAEP_CREDENTIAL_CHANGE: {},
            event_types::RISC_ACCOUNT_DISABLED: {},
            // an event of a type without an action is left to the other handlers
            event_types::RISC_ACCOUNT_ENABLED: {}
        })))
        .await
        .unwrap();
    assert_eq!(action.applied(), ["CaepCredentialChange", "RiscAccountDisabled"]);
}

#[derive(Default)]
struct Sessions {
    terminated: Mutex<Vec<SsfSubject>>,
    reauthenticated: Mutex<Vec<SsfSubject>>,
}

#[async_trait]
impl SsfSessionTerminator for Sessions {
    async fn terminate_sessions(&self, subject: &SsfSubject) -> Result<usize, BoxError> {
        self.terminated.lock().unwrap().push(subject.clone());
        Ok(1)
    }

    async fn require_authentication(&self, subject: &SsfSubject, _issuers: &[String]) -> Result<usize, BoxError> {
        self.reauthenticated.lock().unwrap().push(subject.clone());
        Ok(1)
    }
}

fn config(transmitter: &TestTransmitter, rest: &str) -> SsfReceiverConfig {
    toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{}"
        {rest}
        "#,
        transmitter.issuer(),
        TestTransmitter::AUDIENCE
    ))
    .unwrap()
}

async fn push(receiver: &SsfReceiver, transmitter: &TestTransmitter, event_type: &str) -> u16 {
    let subject = complex(Some(iss_sub(transmitter.issuer(), "alice")), Some(opaque("s1")));
    let set = transmitter.set(event_type, Some(subject));
    receiver.push_handler().handle(None, set.as_bytes()).await.status
}

#[test]
fn key_of_the_configuration_that_is_no_event_type_stops_the_start() {
    let transmitter = TestTransmitter::new();
    let config = config(&transmitter, r#"event-actions = { CaepSessionRevokd = "ignore" }"#);
    let message = config.validate().unwrap_err().to_string();
    assert!(message.contains("event-actions.CaepSessionRevokd"), "{message}");
    assert!(
        SsfReceiver::builder(config)
            .http_client(transmitter.clone())
            .build()
            .is_err()
    );
}

#[test]
fn action_nobody_has_stops_the_start_and_names_the_ones_there_are() {
    let transmitter = TestTransmitter::new();
    let config = config(
        &transmitter,
        r#"event-actions = { CaepCredentialChange = "lock-account" }"#,
    );
    let message = SsfReceiver::builder(config.clone())
        .http_client(transmitter.clone())
        .build()
        .err()
        .unwrap()
        .to_string();
    assert!(message.contains("event-actions.CaepCredentialChange"), "{message}");
    assert!(message.contains("'lock-account'"), "{message}");
    for known in [
        "ignore",
        "log",
        "logout-user",
        "require-authentication",
        "terminate-session",
    ] {
        assert!(message.contains(known), "{message}");
    }
    // the application has it
    assert!(
        SsfReceiver::builder(config)
            .http_client(transmitter.clone())
            .event_action(Recording::named("lock-account"))
            .build()
            .is_ok()
    );
}

#[tokio::test]
async fn events_do_what_the_configuration_maps_them_to() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    let action = Recording::named("lock-account");
    let config = config(
        &transmitter,
        r#"
        [event-actions]
        # as an environment variable has it: the default is taken away
        caepsessionrevoked = "ignore"
        CaepAssuranceLevelChange = "require-authentication"
        RiscAccountDisabled = "LOCK_ACCOUNT"
        RiscAccountEnabled = "log"
        CaepTokenClaimsChange = "terminate-session"
        "#,
    );
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .session_terminator(sessions.clone())
        .event_action(action.clone())
        .build()
        .unwrap();
    // ignored
    assert_eq!(push(&receiver, &transmitter, "CaepSessionRevoked").await, 202);
    assert!(sessions.terminated.lock().unwrap().is_empty());
    // the login is taken out of the session
    assert_eq!(push(&receiver, &transmitter, "CaepAssuranceLevelChange").await, 202);
    assert_eq!(sessions.reauthenticated.lock().unwrap().len(), 1);
    assert!(sessions.terminated.lock().unwrap().is_empty());
    // the action of the application, and one that only logs
    assert_eq!(push(&receiver, &transmitter, "RiscAccountDisabled").await, 202);
    assert_eq!(push(&receiver, &transmitter, "RiscAccountEnabled").await, 202);
    assert_eq!(action.applied(), ["RiscAccountDisabled"]);
    assert!(sessions.terminated.lock().unwrap().is_empty());
    // the session the event names
    assert_eq!(push(&receiver, &transmitter, "CaepTokenClaimsChange").await, 202);
    assert_eq!(sessions.terminated.lock().unwrap().len(), 1);
    // the default that is left: the session and all sessions of the user
    assert_eq!(push(&receiver, &transmitter, "CaepCredentialChange").await, 202);
    assert_eq!(sessions.terminated.lock().unwrap().len(), 3);
}

/// The two lists of 0.9.0 still say which events end sessions.
#[tokio::test]
async fn lists_of_earlier_releases_replace_the_events_mapped_to_their_action() {
    let transmitter = TestTransmitter::new();
    let config = config(
        &transmitter,
        r#"
        [session-termination]
        session-event-types = ["CaepCredentialChange", "RiscAccountDisabled"]
        "#,
    );
    let resolved = config.resolved_event_actions().unwrap();
    // CaepSessionRevoked no longer ends a session; CaepCredentialChange keeps logging the user
    // out, as an event of both lists did
    assert_eq!(
        resolved,
        entries(&[
            (event_types::CAEP_CREDENTIAL_CHANGE, "logout-user"),
            (event_types::RISC_ACCOUNT_DISABLED, "terminate-session"),
        ])
    );
    let sessions = Arc::new(Sessions::default());
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .session_terminator(sessions.clone())
        .build()
        .unwrap();
    assert_eq!(push(&receiver, &transmitter, "CaepSessionRevoked").await, 202);
    assert!(sessions.terminated.lock().unwrap().is_empty());
    assert_eq!(push(&receiver, &transmitter, "RiscAccountDisabled").await, 202);
    assert_eq!(sessions.terminated.lock().unwrap().len(), 1);

    let users: SsfReceiverConfig = toml::from_str(
        r#"
        transmitter-issuer = "https://idp.example"
        expected-audience = "app"
        [session-termination]
        user-event-types = ["RiscAccountPurged"]
        "#,
    )
    .unwrap();
    assert_eq!(
        users.resolved_event_actions().unwrap(),
        entries(&[
            (event_types::CAEP_SESSION_REVOKED, "terminate-session"),
            (event_types::RISC_ACCOUNT_PURGED, "logout-user"),
        ])
    );
    assert_eq!(
        users.configured_event_actions().unwrap(),
        entries(&[(event_types::RISC_ACCOUNT_PURGED, "logout-user")])
    );
}

/// An action applies in any application, not only one that logs users in; and an action that
/// fails has the SET delivered again.
#[tokio::test]
async fn action_is_applied_in_an_application_without_sessions() {
    let transmitter = TestTransmitter::new();
    let action = Recording::named("lock-account");
    let config = |transmitter: &TestTransmitter| {
        config(
            transmitter,
            r#"event-actions = { CaepCredentialChange = "lock-account", RiscAccountDisabled = "logout-user" }"#,
        )
    };
    let receiver = SsfReceiver::builder(config(&transmitter))
        .http_client(transmitter.clone())
        .event_action(action.clone())
        .build()
        .unwrap();
    assert_eq!(push(&receiver, &transmitter, "CaepCredentialChange").await, 202);
    assert_eq!(action.applied(), ["CaepCredentialChange"]);
    // an action for sessions where there are none is not applied; the SET is accepted
    assert_eq!(push(&receiver, &transmitter, "RiscAccountDisabled").await, 202);

    let failing = Recording {
        fails: true,
        ..Recording::named("lock-account")
    };
    let receiver = SsfReceiver::builder(config(&transmitter))
        .http_client(transmitter.clone())
        .event_action(failing)
        .build()
        .unwrap();
    assert_ne!(push(&receiver, &transmitter, "CaepCredentialChange").await, 202);
}
