//! Publishing and delivery through the outbox, polled (RFC 8936) and pushed (RFC 8935), and what
//! the status of a stream does to it (SSF 1.0, section 8.1.2). After `SsfLocalTransmitterTests`,
//! `SsfPushDeliveryTests`, `SsfIdempotentPublishTests`, `SsfTransactionIdTests` and
//! `SsfStreamRulesTests` of the Java library.

mod common;

use std::time::Duration;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::http::SsfHttpResponse;
use easyssf_core::stream::SsfStreamState;
use easyssf_core::{SsfGenericEvent, SsfSubject, event_types};
use easyssf_transmitter::{
    SsfDeadLetterCause, SsfDefaultSubjects, SsfOutboxStatus, SsfPublication, SsfPublishError, SsfTransmitter,
    SsfTransmitterSettings,
};
use serde_json::{Map, json};

fn alice() -> SsfSubject {
    SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")))
}

fn session_revoked() -> SsfGenericEvent {
    SsfGenericEvent::of(
        "CaepSessionRevoked",
        Some(&object(json!({ "event_timestamp": 1_700_000_000 }))),
    )
    .unwrap()
}

async fn publish(transmitter: &SsfTransmitter) -> String {
    let jtis = transmitter.publish(&session_revoked(), &alice()).await.unwrap();
    assert_eq!(jtis.len(), 1);
    jtis[0].clone()
}

async fn statuses(transmitter: &SsfTransmitter, stream_id: &str) -> Vec<SsfOutboxStatus> {
    transmitter
        .outbox_entries(stream_id)
        .await
        .unwrap()
        .iter()
        .map(|entry| entry.status)
        .collect()
}

// ---- publishing

#[tokio::test]
async fn event_goes_to_the_streams_that_have_the_subject_and_the_event_type() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    // no stream: published to nobody
    assert!(
        transmitter
            .publish(&session_revoked(), &alice())
            .await
            .unwrap()
            .is_empty()
    );
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    // refused: an event without a subject
    let nobody = SsfSubject::from(None);
    assert!(matches!(
        transmitter.publish(&session_revoked(), &nobody).await,
        Err(SsfPublishError::InvalidEvent(_))
    ));
    // an event type the stream does not deliver
    let disabled = SsfGenericEvent::of("RiscAccountDisabled", None).unwrap();
    assert!(transmitter.publish(&disabled, &alice()).await.unwrap().is_empty());
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());

    let jti = publish(&transmitter).await;
    let response = poll(&endpoints, &stream_id, json!({})).await;
    assert_eq!(jtis(&response), std::slice::from_ref(&jti));
    assert_eq!(response["moreAvailable"], false);
    let set = response["sets"][&jti].as_str().unwrap();
    // typed as a SET, with the key of the JWK Set
    let header = jsonwebtoken::decode_header(set).unwrap();
    assert_eq!(header.typ.as_deref(), Some("secevent+jwt"));
    assert_eq!(header.kid.as_deref(), transmitter.jwk_set()["keys"][0]["kid"].as_str());
    let claims = claims_of(set);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["jti"], jti);
    assert_eq!(claims["aud"], RECEIVER);
    assert_eq!(
        claims["sub_id"],
        json!({ "format": "iss_sub", "iss": "https://idp.example", "sub": "alice" })
    );
    assert_eq!(
        claims["events"][event_types::CAEP_SESSION_REVOKED]["event_timestamp"],
        1_700_000_000
    );
    assert!(claims["txn"].as_str().is_some_and(|txn| !txn.is_empty()));
    assert!(claims["iat"].is_u64());
}

#[tokio::test]
async fn set_larger_than_the_transmitter_allows_is_refused() {
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            max_set_size: 1000,
            ..settings()
        },
        &PushReceiver::accepting(),
    );
    let stream_id = create_stream(&endpoints(&transmitter), poll_delivery()).await;
    let large = SsfGenericEvent::of(
        "CaepSessionRevoked",
        Some(&object(json!({ "padding": "x".repeat(1000) }))),
    )
    .unwrap();
    let error = transmitter.publish(&large, &alice()).await.unwrap_err();
    assert!(matches!(error, SsfPublishError::TooLarge { max: 1000, .. }), "{error}");
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());
    publish(&transmitter).await;
}

#[tokio::test]
async fn stream_gets_the_events_of_all_subjects_but_the_ones_its_receiver_removed() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let subject = json!({ "format": "iss_sub", "iss": "https://idp.example", "sub": "alice" });
    // what is no subject identifier
    for no_subject in [json!({}), json!({ "sub": "alice" }), json!("alice")] {
        let response = call(
            &endpoints,
            "POST",
            "/subjects/remove",
            Some(json!({ "stream_id": stream_id, "subject": no_subject })),
        )
        .await;
        assert_eq!(response.status, 400, "{no_subject}");
    }
    let removed = call(
        &endpoints,
        "POST",
        "/subjects/remove",
        Some(json!({ "stream_id": stream_id, "subject": subject })),
    )
    .await;
    assert_eq!(removed.status, 204);
    assert!(
        transmitter
            .publish(&session_revoked(), &alice())
            .await
            .unwrap()
            .is_empty()
    );
    // also where the subject is a member of the subject of the event
    let with_session = SsfSubject::from(Some(&subjects::complex(
        Some(subjects::iss_sub("https://idp.example", "alice")),
        Some(subjects::opaque("s1")),
    )));
    assert!(
        transmitter
            .publish(&session_revoked(), &with_session)
            .await
            .unwrap()
            .is_empty()
    );
    // another subject is not affected
    let bob = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "bob")));
    assert_eq!(transmitter.publish(&session_revoked(), &bob).await.unwrap().len(), 1);
    // added again (SSF 1.0, section 8.1.3.2: 200)
    let added = call(
        &endpoints,
        "POST",
        "/subjects/add",
        Some(json!({ "stream_id": stream_id, "subject": subject, "verified": true })),
    )
    .await;
    assert_eq!(added.status, 200);
    assert_eq!(
        transmitter.publish(&session_revoked(), &alice()).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn stream_of_a_transmitter_without_default_subjects_gets_the_events_of_the_subjects_its_receiver_added() {
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            default_subjects: SsfDefaultSubjects::None,
            ..settings()
        },
        &PushReceiver::accepting(),
    );
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    assert_eq!(transmitter.metadata().default_subjects(), Some("NONE"));
    assert!(
        transmitter
            .publish(&session_revoked(), &alice())
            .await
            .unwrap()
            .is_empty()
    );
    let subject = json!({ "format": "iss_sub", "iss": "https://idp.example", "sub": "alice" });
    call(
        &endpoints,
        "POST",
        "/subjects/add",
        Some(json!({ "stream_id": stream_id, "subject": subject })),
    )
    .await;
    assert_eq!(
        transmitter.publish(&session_revoked(), &alice()).await.unwrap().len(),
        1
    );
    call(
        &endpoints,
        "POST",
        "/subjects/remove",
        Some(json!({ "stream_id": stream_id, "subject": subject })),
    )
    .await;
    assert!(
        transmitter
            .publish(&session_revoked(), &alice())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn event_published_under_an_idempotency_key_is_the_same_set_however_often_it_is_published() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let logout = || SsfPublication::of(&session_revoked(), &alice()).idempotency_key("logout-session-1");
    let first = transmitter.publish_with(logout()).await.unwrap();
    let again = transmitter.publish_with(logout()).await.unwrap();
    assert_eq!(first, again);
    assert_eq!(transmitter.outbox_entries(&stream_id).await.unwrap().len(), 1);
    // the jti tells nothing of the key
    assert_eq!(first[0].len(), 64);
    assert!(!first[0].contains("logout"));
    // also once it was delivered, for as long as the outbox keeps it
    poll(&endpoints, &stream_id, json!({})).await;
    poll(&endpoints, &stream_id, json!({ "ack": first })).await;
    assert_eq!(transmitter.publish_with(logout()).await.unwrap(), first);
    assert_eq!(statuses(&transmitter, &stream_id).await, [SsfOutboxStatus::Delivered]);
    // another key, another event type: another SET
    let other_key = SsfPublication::of(&session_revoked(), &alice()).idempotency_key("logout-session-2");
    assert_ne!(transmitter.publish_with(other_key).await.unwrap(), first);
    let other_type = SsfGenericEvent::of("CaepCredentialChange", None).unwrap();
    let other_type = SsfPublication::of(&other_type, &alice()).idempotency_key("logout-session-1");
    assert_ne!(transmitter.publish_with(other_type).await.unwrap(), first);
    // without a key every publication is a new SET
    assert_ne!(publish(&transmitter).await, publish(&transmitter).await);
}

#[tokio::test]
async fn events_of_one_occurrence_are_published_with_one_txn() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let credential_change = SsfGenericEvent::of("CaepCredentialChange", None).unwrap();
    transmitter
        .publish_with(SsfPublication::of(&session_revoked(), &alice()).transaction_id("txn-1"))
        .await
        .unwrap();
    transmitter
        .publish_with(SsfPublication::of(&credential_change, &alice()).transaction_id("txn-1"))
        .await
        .unwrap();
    publish(&transmitter).await;
    let response = poll(&endpoints, &stream_id, json!({})).await;
    let txns: Vec<String> = response["sets"]
        .as_object()
        .unwrap()
        .values()
        .map(|set| claims_of(set.as_str().unwrap())["txn"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(txns[0], "txn-1");
    assert_eq!(txns[1], "txn-1");
    // an event that names none gets one of its own
    assert_ne!(txns[2], "txn-1");
}

// ---- poll delivery

#[tokio::test]
async fn poll_request_that_is_refused_has_acknowledged_nothing() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let jti = publish(&transmitter).await;
    for request in [
        json!({ "ack": [jti], "maxEvents": -1 }),
        json!({ "ack": [jti], "maxEvents": 0.5 }),
        json!({ "ack": [jti], "maxEvents": "1" }),
        json!({ "ack": [jti], "setErrs": [] }),
        json!({ "ack": jti }),
        json!({ "ack": [jti, 1] }),
    ] {
        let response = call(&endpoints, "POST", &format!("/poll/{stream_id}"), Some(request.clone())).await;
        assert_eq!(response.status, 400, "{request}");
        assert_eq!(json_of(&response)["err"], "invalid_request");
    }
    assert_eq!(statuses(&transmitter, &stream_id).await, [SsfOutboxStatus::Pending]);
    // a stream that is pushed to has no poll endpoint
    let pushed = common::endpoints(&common::transmitter());
    let pushed_stream = create_stream(&pushed, push_delivery()).await;
    assert_eq!(
        call(&pushed, "POST", &format!("/poll/{pushed_stream}"), Some(json!({})))
            .await
            .status,
        404
    );
    assert_eq!(
        call(&endpoints, "GET", &format!("/poll/{stream_id}"), None)
            .await
            .status,
        405
    );
}

#[tokio::test]
async fn polled_sets_are_handed_out_until_acknowledged_and_not_again_once_an_error_is_reported() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let first = publish(&transmitter).await;
    let second = publish(&transmitter).await;
    let third = publish(&transmitter).await;
    // the oldest first, as many as asked for, and whether more wait
    let response = poll(
        &endpoints,
        &stream_id,
        json!({ "maxEvents": 2, "returnImmediately": false }),
    )
    .await;
    assert_eq!(jtis(&response), [first.clone(), second.clone()]);
    assert_eq!(response["moreAvailable"], true);
    // not acknowledged: handed out again
    let again = poll(&endpoints, &stream_id, json!({ "maxEvents": 1 })).await;
    assert_eq!(jtis(&again), std::slice::from_ref(&first));
    // acknowledged and reported: settled, the rest is handed out
    let response = poll(
        &endpoints,
        &stream_id,
        json!({ "ack": [first, "unknown-jti"], "setErrs": { second.clone(): { "err": "invalid_key", "description": "unknown key" } } }),
    )
    .await;
    assert_eq!(jtis(&response), std::slice::from_ref(&third));
    assert_eq!(response["moreAvailable"], false);
    let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
    assert_eq!(entries[0].status, SsfOutboxStatus::Delivered);
    assert_eq!(entries[1].status, SsfOutboxStatus::DeadLetter);
    assert_eq!(entries[1].dead_letter_cause, Some(SsfDeadLetterCause::ReceiverError));
    assert!(entries[1].last_error.as_deref().unwrap().contains("invalid_key"));
    assert_eq!(entries[2].status, SsfOutboxStatus::Pending);
    // asking for no SETs acknowledges all the same
    let response = poll(&endpoints, &stream_id, json!({ "maxEvents": 0, "ack": [third] })).await;
    assert!(jtis(&response).is_empty());
    assert!(jtis(&poll(&endpoints, &stream_id, json!({})).await).is_empty());
    // never more than the transmitter hands out at once
    for _ in 0..105 {
        publish(&transmitter).await;
    }
    let response = poll(&endpoints, &stream_id, json!({ "maxEvents": 100000000000000000000.0 })).await;
    assert_eq!(jtis(&response).len(), 100);
    assert_eq!(response["moreAvailable"], true);
}

// ---- the status of a stream

#[tokio::test]
async fn paused_stream_holds_its_events_and_a_disabled_one_drops_them() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let set_status = |status: &'static str| {
        let (endpoints, stream_id) = (endpoints.clone(), stream_id.clone());
        async move {
            let body = json!({ "stream_id": stream_id, "status": status });
            assert_eq!(call(&endpoints, "POST", "/status", Some(body)).await.status, 200);
        }
    };
    let before = publish(&transmitter).await;
    set_status("paused").await;
    let during = publish(&transmitter).await;
    assert_eq!(
        statuses(&transmitter, &stream_id).await,
        [SsfOutboxStatus::Held, SsfOutboxStatus::Held]
    );
    // a paused stream hands out nothing
    let response = poll(&endpoints, &stream_id, json!({})).await;
    assert!(jtis(&response).is_empty());
    assert_eq!(response["moreAvailable"], false);
    // and what waited is there when it is enabled again (SSF 1.0, section 8.1.2)
    set_status("enabled").await;
    assert_eq!(jtis(&poll(&endpoints, &stream_id, json!({})).await), [before, during]);

    // a disabled stream keeps nothing, and gets nothing
    set_status("disabled").await;
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());
    assert!(
        transmitter
            .publish(&session_revoked(), &alice())
            .await
            .unwrap()
            .is_empty()
    );
    // a verification that is asked for is answered and not sent
    let verify = call(&endpoints, "POST", "/verify", Some(json!({ "stream_id": stream_id }))).await;
    assert_eq!(verify.status, 204);
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());
    set_status("enabled").await;
    assert!(jtis(&poll(&endpoints, &stream_id, json!({})).await).is_empty());
    let after = publish(&transmitter).await;
    assert_eq!(jtis(&poll(&endpoints, &stream_id, json!({})).await), [after]);
}

/// SSF 1.0, section 8.1.5: the event that tells the receiver of a status is the one event a
/// paused or disabled stream still gets.
#[tokio::test]
async fn stream_whose_status_the_transmitter_set_hands_out_the_event_that_says_so_and_nothing_else() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let waiting = publish(&transmitter).await;
    assert!(
        transmitter
            .set_stream_status("no-such-stream", SsfStreamState::Paused, None)
            .await
            .is_err()
    );
    let status = transmitter
        .set_stream_status(&stream_id, SsfStreamState::Paused, Some("maintenance"))
        .await
        .unwrap();
    assert!(status.is_paused());
    let response = poll(&endpoints, &stream_id, json!({})).await;
    let handed_out = jtis(&response);
    assert_eq!(handed_out.len(), 1);
    assert_ne!(handed_out[0], waiting);
    let claims = claims_of(response["sets"][&handed_out[0]].as_str().unwrap());
    assert_eq!(
        claims["events"][event_types::SSF_STREAM_UPDATED],
        json!({ "status": "paused", "reason": "maintenance" })
    );
    assert_eq!(claims["sub_id"], json!({ "format": "opaque", "id": stream_id }));
    // the receiver changes its stream before it fetched: the event is still there
    call(
        &endpoints,
        "PATCH",
        "/streams",
        Some(json!({ "stream_id": stream_id, "description": "changed" })),
    )
    .await;
    assert_eq!(jtis(&poll(&endpoints, &stream_id, json!({})).await), handed_out);
    // the same status again tells nothing new
    transmitter
        .set_stream_status(&stream_id, SsfStreamState::Paused, None)
        .await
        .unwrap();
    assert_eq!(transmitter.outbox_entries(&stream_id).await.unwrap().len(), 2);

    // disabled: what waited is dropped, and the event that says so is handed out
    transmitter
        .set_stream_status(&stream_id, SsfStreamState::Disabled, None)
        .await
        .unwrap();
    let response = poll(&endpoints, &stream_id, json!({ "ack": handed_out })).await;
    let disabled = jtis(&response);
    assert_eq!(disabled.len(), 1);
    let claims = claims_of(response["sets"][&disabled[0]].as_str().unwrap());
    assert_eq!(claims["events"][event_types::SSF_STREAM_UPDATED]["status"], "disabled");
    assert!(
        !transmitter
            .outbox_entries(&stream_id)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.jti == waiting)
    );
    // the receiver may enable it again itself
    let enabled = call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "enabled" })),
    )
    .await;
    assert_eq!(enabled.status, 200);
}

#[tokio::test]
async fn verification_is_sent_to_a_paused_and_a_disabled_stream_where_the_transmitter_says_so() {
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            verification_regardless_of_status: true,
            ..settings()
        },
        &PushReceiver::accepting(),
    );
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    for status in ["paused", "disabled"] {
        call(
            &endpoints,
            "POST",
            "/status",
            Some(json!({ "stream_id": stream_id, "status": status })),
        )
        .await;
        call(
            &endpoints,
            "POST",
            "/verify",
            Some(json!({ "stream_id": stream_id, "state": status })),
        )
        .await;
        let response = poll(&endpoints, &stream_id, json!({})).await;
        let handed_out = jtis(&response);
        assert_eq!(handed_out.len(), 1, "{status}");
        let claims = claims_of(response["sets"][&handed_out[0]].as_str().unwrap());
        assert_eq!(claims["events"][event_types::SSF_STREAM_VERIFICATION]["state"], status);
        poll(&endpoints, &stream_id, json!({ "ack": handed_out })).await;
    }
}

// ---- a stream that is disabled and enabled again

/// A publisher that read its stream before it was disabled queues a SET for it. If the stream is
/// enabled again by then, the SET would be delivered: an event of before the stream was
/// disabled, which keeps nothing for later.
#[tokio::test]
async fn set_queued_for_a_stream_as_it_was_before_it_was_disabled_is_not_handed_out() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    // the publisher reads its stream
    let read_before = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    assert_eq!(read_before.generation(), 0);
    for status in ["disabled", "enabled"] {
        call(
            &endpoints,
            "POST",
            "/status",
            Some(json!({ "stream_id": stream_id, "status": status })),
        )
        .await;
    }
    assert_eq!(
        transmitter
            .event_stream(&stream_id)
            .await
            .unwrap()
            .unwrap()
            .generation(),
        1
    );
    // and queues its SETs only now, for the stream as it read it
    let payload = Map::new();
    let subject = subjects::opaque("session-1");
    let mut stale = Vec::new();
    for _ in 0..3 {
        stale.push(
            transmitter
                .dispatch(&read_before, "CaepSessionRevoked", &subject, &payload)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let fresh = publish(&transmitter).await;
    let also_fresh = publish(&transmitter).await;
    assert_eq!(transmitter.outbox_entries(&stream_id).await.unwrap().len(), 5);
    // a receiver that asks for one SET gets the first that is of the stream as it is: the poll
    // reads again for the places the dropped SETs took
    let response = poll(&endpoints, &stream_id, json!({ "maxEvents": 1 })).await;
    assert_eq!(jtis(&response), std::slice::from_ref(&fresh));
    assert_eq!(response["moreAvailable"], true);
    // the SETs of before are dropped, not kept
    let left: Vec<String> = transmitter
        .outbox_entries(&stream_id)
        .await
        .unwrap()
        .iter()
        .map(|entry| entry.jti.clone())
        .collect();
    assert_eq!(left, [fresh.clone(), also_fresh.clone()]);
    assert!(stale.iter().all(|jti| !left.contains(jti)));
    assert_eq!(
        jtis(&poll(&endpoints, &stream_id, json!({ "ack": [fresh] })).await),
        [also_fresh]
    );
}

#[tokio::test]
async fn poll_reads_again_a_bounded_number_of_times() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let read_before = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    for status in ["disabled", "enabled"] {
        call(
            &endpoints,
            "POST",
            "/status",
            Some(json!({ "stream_id": stream_id, "status": status })),
        )
        .await;
    }
    let subject = subjects::opaque("session-1");
    for _ in 0..6 {
        transmitter
            .dispatch(&read_before, "CaepSessionRevoked", &subject, &Map::new())
            .await
            .unwrap();
    }
    let fresh = publish(&transmitter).await;
    // four reads of one place each: four of the six are dropped, and the answer is empty
    let response = poll(&endpoints, &stream_id, json!({ "maxEvents": 1 })).await;
    assert!(jtis(&response).is_empty());
    assert_eq!(transmitter.outbox_entries(&stream_id).await.unwrap().len(), 3);
    assert_eq!(response["moreAvailable"], true);
    // the next poll finds the SET
    assert_eq!(
        jtis(&poll(&endpoints, &stream_id, json!({ "maxEvents": 1 })).await),
        [fresh]
    );
}

#[tokio::test]
async fn set_queued_for_a_stream_as_it_was_before_it_was_disabled_is_not_pushed() {
    let receiver = PushReceiver::accepting();
    let transmitter = transmitter_with(settings(), &receiver);
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, push_delivery()).await;
    let read_before = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    for status in ["disabled", "enabled"] {
        call(
            &endpoints,
            "POST",
            "/status",
            Some(json!({ "stream_id": stream_id, "status": status })),
        )
        .await;
    }
    let stale = transmitter
        .dispatch(
            &read_before,
            "CaepSessionRevoked",
            &subjects::opaque("session-1"),
            &Map::new(),
        )
        .await
        .unwrap()
        .unwrap();
    let fresh = publish(&transmitter).await;
    let summary = transmitter.drain_now().await;
    assert_eq!((summary.delivered, summary.given_up), (1, 1));
    assert_eq!(receiver.pushed(), 1);
    assert_eq!(claims_of(receiver.requests()[0].body.as_deref().unwrap())["jti"], fresh);
    let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
    assert_eq!(entries[0].jti, stale);
    assert_eq!(entries[0].dead_letter_cause, Some(SsfDeadLetterCause::Orphaned));
    assert_eq!(
        entries[0].last_error.as_deref(),
        Some("queued before the stream was disabled")
    );
}

/// A stream that is disabled while a publisher has it in its hands: the publisher looks at the
/// stream again once its SET is queued, and what waits is put right.
#[tokio::test]
async fn set_queued_for_a_stream_that_was_disabled_meanwhile_is_dropped_by_its_publisher() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let read_before = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "disabled" })),
    )
    .await;
    transmitter
        .dispatch(
            &read_before,
            "CaepSessionRevoked",
            &subjects::opaque("session-1"),
            &Map::new(),
        )
        .await
        .unwrap();
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());
    // and for one that was paused meanwhile, it is held
    call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "enabled" })),
    )
    .await;
    let read_enabled = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "paused" })),
    )
    .await;
    transmitter
        .dispatch(
            &read_enabled,
            "CaepSessionRevoked",
            &subjects::opaque("session-1"),
            &Map::new(),
        )
        .await
        .unwrap();
    assert_eq!(statuses(&transmitter, &stream_id).await, [SsfOutboxStatus::Held]);
    // a stream that was deleted meanwhile keeps nothing
    let read_paused = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    call(&endpoints, "DELETE", &format!("/streams?stream_id={stream_id}"), None).await;
    transmitter
        .dispatch(
            &read_paused,
            "SsfStreamUpdated",
            &subjects::opaque(&stream_id),
            &Map::new(),
        )
        .await
        .unwrap();
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());
}

// ---- push delivery

#[tokio::test]
async fn set_is_pushed_to_the_endpoint_of_its_stream_with_the_header_the_receiver_asked_for() {
    let receiver = PushReceiver::accepting();
    let transmitter = transmitter_with(settings(), &receiver);
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    let jti = publish(&transmitter).await;
    assert_eq!(receiver.pushed(), 0);
    let summary = transmitter.drain_now().await;
    assert_eq!(summary.delivered, 1);
    let request = &receiver.requests()[0];
    // RFC 8935, section 2
    assert_eq!(request.method, "POST");
    assert_eq!(request.url.as_str(), "https://rx.example/ssf/push");
    assert_eq!(request.header("Content-Type"), Some("application/secevent+jwt"));
    assert_eq!(request.header("Accept"), Some("application/json"));
    assert_eq!(request.header("Authorization"), Some("Bearer push-secret"));
    assert_eq!(claims_of(request.body.as_deref().unwrap())["jti"], jti);
    assert_eq!(statuses(&transmitter, &stream_id).await, [SsfOutboxStatus::Delivered]);
    // delivered: not pushed again
    assert_eq!(transmitter.drain_now().await, Default::default());
    assert_eq!(receiver.pushed(), 1);
}

#[tokio::test]
async fn set_the_receiver_refuses_is_given_up_and_not_pushed_again() {
    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(
        400,
        json!({ "err": "invalid_audience", "description": "not for me" }).to_string(),
    ));
    let transmitter = transmitter_with(settings(), &receiver);
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    assert_eq!(transmitter.drain_now().await.given_up, 1);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!(entry.status, SsfOutboxStatus::DeadLetter);
    assert_eq!(entry.dead_letter_cause, Some(SsfDeadLetterCause::Refused));
    // the error code, and not the description, which is text of the receiver
    assert_eq!(entry.last_error.as_deref(), Some("HTTP 400 invalid_audience"));
    transmitter.drain_now().await;
    assert_eq!(receiver.pushed(), 1);
}

#[tokio::test]
async fn failed_push_is_tried_again_with_a_backoff_and_given_up_after_the_last_attempt() {
    let clock = TestClock::new();
    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(500, ""));
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            clock: clock.clock(),
            ..settings()
        },
        &receiver,
    );
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    assert_eq!(transmitter.drain_now().await.retried, 1);
    // not before its time
    transmitter.drain_now().await;
    assert_eq!(receiver.pushed(), 1);
    let waits = [1, 5, 30, 120, 600, 3600, 6 * 3600, 24 * 3600];
    for (attempt, wait) in waits.iter().enumerate() {
        clock.advance(Duration::from_secs(*wait) - Duration::from_millis(10));
        transmitter.drain_now().await;
        assert_eq!(receiver.pushed(), attempt + 1, "before the wait of {wait} s is over");
        clock.advance(Duration::from_millis(10));
        let summary = transmitter.drain_now().await;
        assert_eq!(receiver.pushed(), attempt + 2);
        // given up after the ninth attempt, when the last wait was waited as well
        assert_eq!(
            summary.given_up,
            usize::from(attempt == waits.len() - 1),
            "attempt {}",
            attempt + 2
        );
    }
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!(entry.attempts, 9);
    assert_eq!(entry.status, SsfOutboxStatus::DeadLetter);
    assert_eq!(entry.dead_letter_cause, Some(SsfDeadLetterCause::AttemptsExhausted));
    assert_eq!(entry.last_error.as_deref(), Some("HTTP 500"));
    clock.advance(Duration::from_secs(24 * 3600));
    transmitter.drain_now().await;
    assert_eq!(receiver.pushed(), 9);
    // kept for whoever operates the transmitter, for a week
    assert_eq!(transmitter.outbox_entries(&stream_id).await.unwrap().len(), 1);
    clock.advance(Duration::from_secs(7 * 24 * 3600));
    transmitter.drain_now().await;
    assert!(transmitter.outbox_entries(&stream_id).await.unwrap().is_empty());
}

/// RFC 9110, section 10.2.3: `Retry-After` is a number of seconds or a date.
#[tokio::test]
async fn receiver_that_asks_to_wait_until_a_date_is_waited_for() {
    let clock = TestClock::new();
    let now = (clock.clock())();
    let busy = |retry_after: &str| SsfHttpResponse::new(503, "").with_header("Retry-After", retry_after);
    let receiver = PushReceiver::default().respond(busy("as soon as possible"));
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            clock: clock.clock(),
            ..settings()
        },
        &receiver,
    );
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    // what is neither is a push that failed, and is counted
    assert_eq!(transmitter.drain_now().await.retried, 1);
    let entry = transmitter.outbox_entries(&stream_id).await.unwrap().remove(0);
    assert_eq!(entry.attempts, 1);

    // a date far away: waited for, as long as the transmitter lets a receiver put it off
    clock.advance(Duration::from_secs(3600));
    receiver.then(busy("Fri, 01 Jan 2100 00:00:00 GMT"));
    let summary = transmitter.drain_now().await;
    assert_eq!((summary.deferred, summary.retried), (1, 0));
    let entry = transmitter.outbox_entries(&stream_id).await.unwrap().remove(0);
    assert_eq!(entry.attempts, 1);
    assert_eq!(entry.next_attempt_at, Some(now + Duration::from_secs(2 * 3600)));

    // a date that is over is no time to wait: due at once, and still no attempt
    clock.advance(Duration::from_secs(3600));
    receiver.then(busy("Sun, 06 Nov 1994 08:49:37 GMT"));
    assert_eq!(transmitter.drain_now().await.deferred, 1);
    receiver.then(SsfHttpResponse::new(202, ""));
    assert_eq!(transmitter.drain_now().await.delivered, 1);
}

#[tokio::test]
async fn receiver_that_asks_to_wait_is_waited_for_and_no_attempt_is_counted() {
    let clock = TestClock::new();
    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(429, "").with_header("Retry-After", "120"));
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            clock: clock.clock(),
            ..settings()
        },
        &receiver,
    );
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    let first = publish(&transmitter).await;
    let second = publish(&transmitter).await;
    let summary = transmitter.drain_now().await;
    assert_eq!(summary.deferred, 1);
    // a receiver that cannot take a SET is tried once per look, not once per SET
    assert_eq!(receiver.pushed(), 1);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!((entry.attempts, entry.status), (0, SsfOutboxStatus::Pending));
    clock.advance(Duration::from_secs(119));
    // the second SET was not put off itself: it is tried, and put off as well
    transmitter.drain_now().await;
    assert_eq!(
        claims_of(receiver.requests()[1].body.as_deref().unwrap())["jti"],
        second
    );
    receiver.then(SsfHttpResponse::new(202, ""));
    clock.advance(Duration::from_secs(121));
    assert_eq!(transmitter.drain_now().await.delivered, 2);
    // in the order they were queued
    let pushed: Vec<_> = receiver.requests()[2..]
        .iter()
        .map(|request| claims_of(request.body.as_deref().unwrap())["jti"].clone())
        .collect();
    assert_eq!(pushed, [json!(first), json!(second)]);
    // more than an hour is not waited
    let patient = PushReceiver::default().respond(SsfHttpResponse::new(503, "").with_header("Retry-After", "86400"));
    let transmitter = transmitter_with(settings(), &patient);
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    transmitter.drain_now().await;
    let next = transmitter.outbox_entries(&stream_id).await.unwrap()[0]
        .next_attempt_at
        .unwrap();
    assert!(next.duration_since(std::time::SystemTime::now()).unwrap() <= Duration::from_secs(3600));
}

#[tokio::test]
async fn receiver_that_cannot_be_reached_is_tried_again() {
    let receiver = PushReceiver::default();
    let transmitter = transmitter_with(settings(), &receiver);
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    assert_eq!(transmitter.drain_now().await.retried, 1);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!(entry.attempts, 1);
    // not what the HTTP client said, which may name the push endpoint with its query
    assert_eq!(entry.last_error.as_deref(), Some("The request failed"));
}

/// The endpoint policy is asked again right before every push.
#[tokio::test]
async fn set_for_an_endpoint_the_transmitter_no_longer_pushes_to_is_given_up() {
    let receiver = PushReceiver::accepting();
    let allowed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let asked = allowed.clone();
    let transmitter = SsfTransmitter::builder(settings(), easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .push_endpoint_policy(move |_, _| {
            (!asked.load(std::sync::atomic::Ordering::SeqCst))
                .then(|| "the host is not one of this receiver".to_owned())
        })
        .build()
        .unwrap();
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    allowed.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(transmitter.drain_now().await.given_up, 1);
    assert_eq!(receiver.pushed(), 0);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!(
        entry.last_error.as_deref(),
        Some("the push endpoint is not allowed: the host is not one of this receiver")
    );
}

#[tokio::test]
async fn pushed_stream_that_is_paused_holds_and_one_that_changes_to_poll_hands_out_what_waited() {
    let receiver = PushReceiver::accepting();
    let transmitter = transmitter_with(settings(), &receiver);
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, push_delivery()).await;
    call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "paused" })),
    )
    .await;
    let held = publish(&transmitter).await;
    assert_eq!(transmitter.drain_now().await, Default::default());
    assert_eq!(receiver.pushed(), 0);
    // the transmitter pauses by itself: the event that says so is pushed all the same
    transmitter
        .set_stream_status(&stream_id, SsfStreamState::Enabled, None)
        .await
        .unwrap();
    transmitter
        .set_stream_status(&stream_id, SsfStreamState::Paused, None)
        .await
        .unwrap();
    transmitter.drain_now().await;
    let pushed: Vec<_> = receiver
        .requests()
        .iter()
        .map(|request| claims_of(request.body.as_deref().unwrap()))
        .collect();
    // the events about the status go out, and nothing else: no look through the outbox fell
    // into the moment the stream was enabled
    assert_eq!(pushed.len(), 2);
    assert_eq!(
        pushed[0]["events"][event_types::SSF_STREAM_UPDATED]["status"],
        "enabled"
    );
    assert_eq!(pushed[1]["events"][event_types::SSF_STREAM_UPDATED]["status"], "paused");
    // what waits for a stream goes the way the stream is delivered now
    let waiting = publish(&transmitter).await;
    call(
        &endpoints,
        "PATCH",
        "/streams",
        Some(json!({ "stream_id": stream_id, "delivery": poll_delivery() })),
    )
    .await;
    call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "enabled" })),
    )
    .await;
    assert_eq!(jtis(&poll(&endpoints, &stream_id, json!({})).await), [held, waiting]);
    assert_eq!(receiver.pushed(), 2);
}

#[tokio::test]
async fn delivery_in_the_background_pushes_when_a_set_is_queued() {
    let receiver = PushReceiver::accepting();
    let transmitter = transmitter_with(settings(), &receiver);
    create_stream(&endpoints(&transmitter), push_delivery()).await;
    transmitter.start();
    transmitter.start();
    assert!(transmitter.is_running());
    publish(&transmitter).await;
    easyssf_test::eventually(Duration::from_secs(2), "the push", || receiver.pushed() == 1).await;
    transmitter.stop().await;
    assert!(!transmitter.is_running());
    publish(&transmitter).await;
    easyssf_test::during(Duration::from_millis(100), "no push while stopped", || {
        receiver.pushed() == 1
    })
    .await;
}

#[test]
fn transmitter_that_offers_push_needs_something_to_push_with() {
    let built = SsfTransmitter::builder(settings(), easyssf_transmitter::JwtSsfSetSigner::generate()).build();
    assert!(built.err().unwrap().contains("HTTP client"));
    let poll_only = SsfTransmitterSettings {
        delivery_methods: vec![easyssf_core::SsfDeliveryMethod::Poll],
        ..settings()
    };
    assert!(
        SsfTransmitter::builder(poll_only, easyssf_transmitter::JwtSsfSetSigner::generate())
            .build()
            .is_ok()
    );
}

/// A handler of a web framework and a spawned task need a future that is `Send`: publishing
/// holds no `&dyn SsfEvent` while it waits.
#[tokio::test]
async fn event_is_published_from_a_spawned_task() {
    fn spawnable<F: Future + Send>(future: F) -> F {
        future
    }
    let transmitter = common::transmitter();
    let event = SsfGenericEvent::builder("CaepSessionRevoked").build();
    let subject = SsfSubject::from(Some(&subjects::iss_sub(transmitter.issuer(), "alice")));
    let published = spawnable(transmitter.publish(&event, &subject)).await.unwrap();
    assert!(published.is_empty(), "no stream asked for it: {published:?}");
}

/// A host name may lead somewhere else than it did when the stream was created.
#[tokio::test]
async fn set_for_a_host_that_leads_into_a_private_network_by_now_is_given_up() {
    let receiver = PushReceiver::accepting();
    let inside = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asked = inside.clone();
    let mut settings = settings();
    settings.public_push_endpoints_only = true;
    let transmitter = SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .push_host_resolver(move |_| {
            let address = match asked.load(std::sync::atomic::Ordering::SeqCst) {
                true => "169.254.169.254",
                false => "93.184.216.34",
            };
            vec![address.parse().unwrap()]
        })
        .build()
        .unwrap();
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    inside.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(transmitter.drain_now().await.given_up, 1);
    assert_eq!(receiver.pushed(), 0);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!(
        entry.last_error.as_deref(),
        Some("the push endpoint is not allowed: delivery.endpoint_url must not lead into a private network")
    );
}

// ---- a SET that waits to be pushed for a stream that is polled by now

/// A transmitter whose outbox the test has in its hands, with a clock it moves and a lock it
/// can keep busy.
fn transmitter_handing_over(
    receiver: &PushReceiver,
    outbox: &std::sync::Arc<easyssf_transmitter::InMemorySsfOutboxStore>,
    clock: &TestClock,
    busy: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> SsfTransmitter {
    struct Lock(
        easyssf_transmitter::SsfLocalTransmitterLock,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    );
    #[async_trait::async_trait]
    impl easyssf_transmitter::SsfTransmitterLock for Lock {
        async fn try_acquire(&self, name: &str, holder: &str, lease: Duration) -> Result<bool, easyssf_core::BoxError> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(false);
            }
            self.0.try_acquire(name, holder, lease).await
        }

        async fn release(&self, name: &str, holder: &str) -> Result<(), easyssf_core::BoxError> {
            self.0.release(name, holder).await
        }
    }
    let mut settings = settings();
    settings.clock = clock.clock();
    SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .outbox_store(outbox.clone())
        .lock(Lock(Default::default(), busy.clone()))
        .build()
        .unwrap()
}

/// A stream with a SET that waits to be pushed though the stream is polled by now: the stream
/// was changed while the SET was being queued, and the change did not see it.
async fn polled_stream_with_a_set_to_push(
    transmitter: &SsfTransmitter,
    outbox: &easyssf_transmitter::InMemorySsfOutboxStore,
) -> (String, String) {
    use easyssf_transmitter::SsfOutboxStore;
    let endpoints = endpoints(transmitter);
    let stream_id = create_stream(&endpoints, push_delivery()).await;
    let jti = publish(transmitter).await;
    call(
        &endpoints,
        "PATCH",
        "/streams",
        Some(json!({ "stream_id": stream_id, "delivery": poll_delivery() })),
    )
    .await;
    outbox
        .change_delivery(
            ISSUER,
            &stream_id,
            easyssf_core::SsfDeliveryMethod::Push,
            std::time::SystemTime::now(),
        )
        .await
        .unwrap();
    (stream_id, jti)
}

/// The SET is one of the stream still: it is not given up as one nobody waits for, and not
/// pushed to where the stream pointed.
#[tokio::test]
async fn set_queued_for_a_stream_that_is_polled_now_is_put_off_and_not_given_up() {
    let receiver = PushReceiver::accepting();
    let outbox = std::sync::Arc::new(easyssf_transmitter::InMemorySsfOutboxStore::new());
    let clock = TestClock::new();
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transmitter = transmitter_handing_over(&receiver, &outbox, &clock, &busy);
    let (stream_id, jti) = polled_stream_with_a_set_to_push(&transmitter, &outbox).await;
    // somebody is changing a stream: it cannot be handed over now
    busy.store(true, std::sync::atomic::Ordering::SeqCst);
    let queued_at = clock.clock()();
    let summary = transmitter.drain_now().await;
    assert_eq!((summary.given_up, summary.delivered, summary.deferred), (0, 0, 1));
    assert_eq!(receiver.pushed(), 0);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!(entry.status, SsfOutboxStatus::Pending);
    assert_eq!(entry.dead_letter_cause, None);
    // put off, and no attempt is counted
    assert_eq!(entry.attempts, 0);
    assert_eq!(entry.next_attempt_at, Some(queued_at + Duration::from_secs(5)));
    assert_eq!(
        entry.last_error.as_deref(),
        Some("the stream is polled now, the SET is handed over")
    );
    // not looked at before its time
    assert_eq!(transmitter.drain_now().await, Default::default());
    // and handed over once the streams are free
    busy.store(false, std::sync::atomic::Ordering::SeqCst);
    clock.advance(Duration::from_secs(5));
    let summary = transmitter.drain_now().await;
    assert_eq!((summary.given_up, summary.delivered), (0, 0));
    assert_eq!(receiver.pushed(), 0);
    assert_eq!(
        jtis(&poll(&endpoints(&transmitter), &stream_id, json!({})).await),
        [jti]
    );
}

/// After `setQueuedForAStreamThatIsPolledByTheTimeItIsPushedGoesToThePoll` of the Java library.
#[tokio::test]
async fn set_queued_for_a_stream_that_is_polled_by_the_time_it_is_pushed_goes_to_the_poll() {
    let receiver = PushReceiver::accepting();
    let outbox = std::sync::Arc::new(easyssf_transmitter::InMemorySsfOutboxStore::new());
    let clock = TestClock::new();
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transmitter = transmitter_handing_over(&receiver, &outbox, &clock, &busy);
    let (stream_id, jti) = polled_stream_with_a_set_to_push(&transmitter, &outbox).await;
    let second = publish(&transmitter).await;
    let summary = transmitter.drain_now().await;
    assert_eq!((summary.given_up, summary.delivered), (0, 0));
    assert_eq!(receiver.pushed(), 0);
    let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
    assert!(entries.iter().all(|entry| {
        entry.delivery == easyssf_core::SsfDeliveryMethod::Poll
            && entry.status == SsfOutboxStatus::Pending
            // what the look through the outbox said of it afterwards changed nothing
            && entry.next_attempt_at.is_none()
            && entry.last_error.is_none()
    }));
    // to be had with a poll, in the order they were published in
    assert_eq!(
        jtis(&poll(&endpoints(&transmitter), &stream_id, json!({})).await),
        [jti, second]
    );
    // nothing is left to push
    assert_eq!(transmitter.drain_now().await, Default::default());
}

/// What is handed over is put right as for any change of the stream, for the stream as it is
/// then: one that is paused as well holds it.
#[tokio::test]
async fn set_queued_for_a_stream_that_is_polled_now_and_paused_is_held_for_the_poll() {
    let receiver = PushReceiver::accepting();
    let outbox = std::sync::Arc::new(easyssf_transmitter::InMemorySsfOutboxStore::new());
    let clock = TestClock::new();
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transmitter = transmitter_handing_over(&receiver, &outbox, &clock, &busy);
    let (stream_id, jti) = polled_stream_with_a_set_to_push(&transmitter, &outbox).await;
    let endpoints = endpoints(&transmitter);
    // paused behind the back of what waits: the entry is still due to be pushed
    call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "paused" })),
    )
    .await;
    {
        use easyssf_transmitter::SsfOutboxStore;
        outbox.release(ISSUER, &stream_id).await.unwrap();
        outbox
            .change_delivery(
                ISSUER,
                &stream_id,
                easyssf_core::SsfDeliveryMethod::Push,
                std::time::SystemTime::now(),
            )
            .await
            .unwrap();
    }
    transmitter.drain_now().await;
    assert_eq!(receiver.pushed(), 0);
    let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
    let waiting: Vec<_> = entries.iter().filter(|entry| entry.jti == jti).collect();
    assert_eq!(waiting[0].delivery, easyssf_core::SsfDeliveryMethod::Poll);
    assert_eq!(waiting[0].status, SsfOutboxStatus::Held);
}

/// After `entryATickHoldsKeepsItsKindWhenItsStreamChangesUntilTheClaimHasRunOut` and
/// `entryATickHoldsIsHandedOverAndIsNotThatTicksAnyMore` of the Java library.
#[tokio::test]
async fn entry_a_look_holds_keeps_its_delivery_when_its_stream_changes_and_is_handed_over_by_that_look() {
    use easyssf_core::SsfDeliveryMethod;
    use easyssf_transmitter::{SsfOutboxEntry, SsfOutboxStore, SsfOutboxUpdate};
    let outbox = easyssf_transmitter::InMemorySsfOutboxStore::new();
    let now = std::time::SystemTime::now();
    let entry = SsfOutboxEntry {
        id: "1".to_owned(),
        stream_id: "s".to_owned(),
        delivery: SsfDeliveryMethod::Push,
        jti: "a".to_owned(),
        event_type: event_types::CAEP_SESSION_REVOKED.to_owned(),
        set: "header.a.signature".to_owned(),
        status: SsfOutboxStatus::Pending,
        attempts: 0,
        next_attempt_at: None,
        last_error: None,
        dead_letter_cause: None,
        generation: 1,
        carried: Default::default(),
        claim: None,
        queued_at: now,
        settled_at: None,
    };
    outbox.enqueue_if_absent(ISSUER, &entry).await.unwrap();
    let lease = Duration::from_secs(30);
    assert_eq!(outbox.claim_due_pushes(ISSUER, now, 10, lease).await.unwrap().len(), 1);
    // its stream changes: a push may be under way, so it stays with the look that has it
    outbox
        .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, now)
        .await
        .unwrap();
    assert!(outbox.pending_polls(ISSUER, "s", 10).await.unwrap().is_empty());
    // until its claim has run out
    outbox
        .change_delivery(ISSUER, "s", SsfDeliveryMethod::Poll, now + lease)
        .await
        .unwrap();
    assert_eq!(outbox.pending_polls(ISSUER, "s", 10).await.unwrap().len(), 1);
    outbox
        .change_delivery(ISSUER, "s", SsfDeliveryMethod::Push, now + lease)
        .await
        .unwrap();
    assert_eq!(outbox.claim_due_pushes(ISSUER, now, 10, lease).await.unwrap().len(), 1);
    // the look that has it hands it over, and it is not that look's any more
    outbox.hand_over(ISSUER, "s", SsfDeliveryMethod::Poll).await.unwrap();
    // what the look says of it afterwards changes nothing
    for update in [
        SsfOutboxUpdate::Retry {
            attempts: 0,
            next_attempt_at: now + Duration::from_secs(5),
            error: "handed over".to_owned(),
        },
        SsfOutboxUpdate::Held,
        SsfOutboxUpdate::GivenUp {
            cause: SsfDeadLetterCause::Orphaned,
            reason: "orphaned".to_owned(),
            attempts: 0,
            at: now,
        },
        SsfOutboxUpdate::Delivered { at: now },
    ] {
        outbox.update(ISSUER, "1", None, &update).await.unwrap();
    }
    let polled = outbox.pending_polls(ISSUER, "s", 10).await.unwrap();
    assert_eq!(polled.len(), 1);
    assert_eq!(
        (polled[0].next_attempt_at, polled[0].last_error.as_deref()),
        (None, None)
    );
    assert!(
        outbox
            .claim_due_pushes(ISSUER, now, 10, lease)
            .await
            .unwrap()
            .is_empty()
    );
}

/// What was taken to be pushed and is taken again is held by who took it last: what one who
/// took it before says of it changes nothing.
#[tokio::test]
async fn look_that_was_overtaken_says_nothing_of_a_set_another_look_has_by_now() {
    use easyssf_transmitter::{SsfOutboxStore, SsfOutboxUpdate};
    let receiver = PushReceiver::accepting();
    let outbox = std::sync::Arc::new(easyssf_transmitter::InMemorySsfOutboxStore::new());
    let clock = TestClock::new();
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transmitter = transmitter_handing_over(&receiver, &outbox, &clock, &busy);
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    let now = clock.clock()();
    let lease = Duration::from_secs(30);
    let first = outbox.claim_due_pushes(ISSUER, now, 10, lease).await.unwrap();
    let second = outbox.claim_due_pushes(ISSUER, now, 10, lease).await.unwrap();
    assert!(first[0].claim.is_some());
    assert_ne!(first[0].claim, second[0].claim);
    let given_up = SsfOutboxUpdate::GivenUp {
        cause: SsfDeadLetterCause::AttemptsExhausted,
        reason: "down".to_owned(),
        attempts: 9,
        at: now,
    };
    for claim in [first[0].claim.as_deref(), Some("made-up")] {
        outbox.update(ISSUER, &first[0].id, claim, &given_up).await.unwrap();
    }
    assert_eq!(statuses(&transmitter, &stream_id).await, [SsfOutboxStatus::Pending]);
    // the look of the transmitter has it then, and says what became of it
    assert_eq!(transmitter.drain_now().await.delivered, 1);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!((entry.status, &entry.claim), (SsfOutboxStatus::Delivered, &None));
}

/// After `failedHandOverDoesNotSpendTheLastPushAttempt` and `handOverThatFailsCostsNoAttempt`
/// of the Java library. The hand-over may fail, a store that is away for a moment. That is no
/// attempt to push: with a single attempt allowed the SET would be given up without ever having
/// been pushed, and nothing would move it to the poll afterwards.
#[tokio::test]
async fn hand_over_that_fails_costs_no_attempt_and_does_not_say_what_the_store_said() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::SystemTime;

    use easyssf_core::BoxError;
    use easyssf_transmitter::{InMemorySsfOutboxStore, InMemorySsfStreamStore, SsfEventStream, SsfStreamStore};

    /// Streams that cannot be read once a number of reads is used up.
    struct Streams(InMemorySsfStreamStore, Arc<AtomicI32>);
    #[async_trait::async_trait]
    impl SsfStreamStore for Streams {
        async fn find(&self, issuer: &str, stream_id: &str) -> Result<Option<SsfEventStream>, BoxError> {
            if self.1.fetch_sub(1, Ordering::SeqCst) == 0 {
                return Err("jdbc:postgresql://db.internal/outbox is away".into());
            }
            self.0.find(issuer, stream_id).await
        }

        async fn find_all(&self, issuer: &str) -> Result<Vec<SsfEventStream>, BoxError> {
            self.0.find_all(issuer).await
        }

        async fn save(&self, issuer: &str, stream: &SsfEventStream) -> Result<(), BoxError> {
            self.0.save(issuer, stream).await
        }

        async fn touch(&self, issuer: &str, stream_id: &str, at: SystemTime) -> Result<(), BoxError> {
            self.0.touch(issuer, stream_id, at).await
        }

        async fn delete(&self, issuer: &str, stream_id: &str) -> Result<bool, BoxError> {
            self.0.delete(issuer, stream_id).await
        }
    }

    let receiver = PushReceiver::accepting();
    let outbox = Arc::new(InMemorySsfOutboxStore::new());
    let clock = TestClock::new();
    let reads_left = Arc::new(AtomicI32::new(i32::MAX));
    let mut settings = settings();
    settings.clock = clock.clock();
    settings.outbox.max_attempts = 1;
    let transmitter = SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .outbox_store(outbox.clone())
        .stream_store(Streams(InMemorySsfStreamStore::new(), reads_left.clone()))
        .build()
        .unwrap();
    let (stream_id, jti) = polled_stream_with_a_set_to_push(&transmitter, &outbox).await;
    // the look reads the stream of the SET, and the hand-over cannot read it again
    reads_left.store(1, Ordering::SeqCst);
    let summary = transmitter.drain_now().await;
    reads_left.store(i32::MAX, Ordering::SeqCst);
    assert_eq!((summary.given_up, summary.retried, summary.deferred), (0, 0, 1));
    assert_eq!(receiver.pushed(), 0);
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!((entry.status, entry.attempts), (SsfOutboxStatus::Pending, 0));
    assert_eq!(
        entry.last_error.as_deref(),
        Some("the stream is polled now, the SET could not be handed over")
    );
    // the store is back
    clock.advance(Duration::from_secs(5));
    assert_eq!(transmitter.drain_now().await.given_up, 0);
    assert_eq!(receiver.pushed(), 0);
    assert_eq!(
        jtis(&poll(&endpoints(&transmitter), &stream_id, json!({})).await),
        [jti]
    );
}

/// After `setPublishedWhileItsStreamBecomesPolledIsPushedOrFetched` of the Java library. A push
/// that is under way when its stream becomes a polled one is finished first: if the receiver
/// accepts the SET it is delivered and not offered to the poll as well, and if the push fails
/// the SET is handed over then, by the look that pushed it.
#[tokio::test]
async fn set_that_is_being_pushed_when_its_stream_becomes_polled_is_pushed_or_fetched_and_not_both() {
    use std::sync::{Arc, Mutex, OnceLock};

    use easyssf_core::BoxError;
    use easyssf_core::http::{SsfHttpClient, SsfHttpRequest};
    use easyssf_transmitter::{InMemorySsfOutboxStore, SsfTransmitterEndpoints};

    /// A receiver whose stream becomes a polled one while it is pushed to.
    #[derive(Clone, Default)]
    struct ChangingItsMind {
        endpoints: Arc<OnceLock<(SsfTransmitterEndpoints, String)>>,
        answers: Arc<Mutex<Vec<u16>>>,
    }
    #[async_trait::async_trait]
    impl SsfHttpClient for ChangingItsMind {
        async fn execute(&self, _request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
            let (endpoints, stream_id) = self.endpoints.get().unwrap();
            call(
                endpoints,
                "PATCH",
                "/streams",
                Some(json!({ "stream_id": stream_id, "delivery": poll_delivery() })),
            )
            .await;
            Ok(SsfHttpResponse::new(self.answers.lock().unwrap().remove(0), ""))
        }
    }

    for (answer, delivered) in [(202, true), (503, false)] {
        let receiver = ChangingItsMind::default();
        receiver.answers.lock().unwrap().push(answer);
        let clock = TestClock::new();
        let mut settings = settings();
        settings.clock = clock.clock();
        // the rules of a push are not for a SET that is to be fetched: not its last attempt
        settings.outbox.max_attempts = 1;
        let transmitter = SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
            .http_client(receiver.clone())
            .outbox_store(Arc::new(InMemorySsfOutboxStore::new()))
            .build()
            .unwrap();
        let endpoints = endpoints(&transmitter);
        let stream_id = create_stream(&endpoints, push_delivery()).await;
        let _ = receiver.endpoints.set((endpoints.clone(), stream_id.clone()));
        let jti = publish(&transmitter).await;
        let summary = transmitter.drain_now().await;
        let fetched = || async { jtis(&poll(&endpoints, &stream_id, json!({})).await) };
        if delivered {
            // noted when the push was over, and not there to be fetched as well
            assert_eq!(summary.delivered, 1);
            let pushed: Vec<_> = transmitter
                .outbox_entries(&stream_id)
                .await
                .unwrap()
                .into_iter()
                .filter(|entry| entry.jti == jti)
                .map(|entry| entry.status)
                .collect();
            assert_eq!(pushed, [SsfOutboxStatus::Delivered]);
            assert!(!fetched().await.contains(&jti));
        } else {
            // the push failed: the look reads the stream once more before it says so, and
            // hands the SET over; no attempt is counted, and the last one is not spent
            assert_eq!((summary.retried, summary.given_up, summary.deferred), (0, 0, 1));
            let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
            let handed_over: Vec<_> = entries.iter().filter(|entry| entry.jti == jti).collect();
            assert_eq!(
                (handed_over[0].status, handed_over[0].attempts),
                (SsfOutboxStatus::Pending, 0)
            );
            assert!(fetched().await.contains(&jti));
        }
    }
}

/// After `resultForAnEntryWhoseStreamWasPausedMeanwhileCounts` of the Java library. A stream that
/// is paused while a push is under way leaves that push to finish: a SET the receiver accepts is
/// delivered and not pushed again when the stream is enabled, and one whose push fails waits
/// with the others.
#[tokio::test]
async fn set_that_is_being_pushed_when_its_stream_is_paused_is_delivered_and_not_pushed_again() {
    use std::sync::{Arc, Mutex, OnceLock};

    use easyssf_core::BoxError;
    use easyssf_core::http::{SsfHttpClient, SsfHttpRequest};
    use easyssf_transmitter::{InMemorySsfOutboxStore, SsfTransmitterEndpoints};

    /// A receiver whose stream is paused while it is pushed to for the first time.
    #[derive(Clone, Default)]
    struct PausedMeanwhile {
        endpoints: Arc<OnceLock<(SsfTransmitterEndpoints, String)>>,
        answers: Arc<Mutex<Vec<u16>>>,
        pushed: Arc<Mutex<usize>>,
    }
    #[async_trait::async_trait]
    impl SsfHttpClient for PausedMeanwhile {
        async fn execute(&self, _request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
            let first = {
                let mut pushed = self.pushed.lock().unwrap();
                *pushed += 1;
                *pushed == 1
            };
            if first {
                let (endpoints, stream_id) = self.endpoints.get().unwrap();
                call(
                    endpoints,
                    "POST",
                    "/status",
                    Some(json!({ "stream_id": stream_id, "status": "paused" })),
                )
                .await;
            }
            let mut answers = self.answers.lock().unwrap();
            let answer = if answers.is_empty() { 202 } else { answers.remove(0) };
            Ok(SsfHttpResponse::new(answer, ""))
        }
    }

    for (answer, delivered) in [(202, true), (503, false)] {
        let receiver = PausedMeanwhile::default();
        receiver.answers.lock().unwrap().push(answer);
        let clock = TestClock::new();
        let mut settings = settings();
        settings.clock = clock.clock();
        settings.outbox.batch_size = 1;
        let transmitter = SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
            .http_client(receiver.clone())
            .outbox_store(Arc::new(InMemorySsfOutboxStore::new()))
            .build()
            .unwrap();
        let endpoints = endpoints(&transmitter);
        let stream_id = create_stream(&endpoints, push_delivery()).await;
        let _ = receiver.endpoints.set((endpoints.clone(), stream_id.clone()));
        let jti = publish(&transmitter).await;
        let later = publish(&transmitter).await;
        let summary = transmitter.drain_now().await;
        let status_of = |jti: String| {
            let (transmitter, stream_id) = (transmitter.clone(), stream_id.clone());
            async move {
                let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
                let entry = entries.iter().find(|entry| entry.jti == jti).unwrap();
                (entry.status, entry.attempts)
            }
        };
        // what waited with it is held
        assert_eq!(status_of(later.clone()).await, (SsfOutboxStatus::Held, 0));
        if delivered {
            // noted when the push was over
            assert_eq!(summary.delivered, 1);
            assert_eq!(status_of(jti.clone()).await, (SsfOutboxStatus::Delivered, 0));
        } else {
            // the push failed, as a push does; the next look finds the stream paused
            assert_eq!((summary.delivered, summary.retried), (0, 1));
            assert_eq!(status_of(jti.clone()).await, (SsfOutboxStatus::Pending, 1));
            clock.advance(Duration::from_secs(2));
            assert_eq!(transmitter.drain_now().await.held, 1);
            assert_eq!(status_of(jti.clone()).await, (SsfOutboxStatus::Held, 1));
        }
        assert_eq!(*receiver.pushed.lock().unwrap(), 1);
        // enabled again: what the receiver has is not pushed once more
        call(
            &endpoints,
            "POST",
            "/status",
            Some(json!({ "stream_id": stream_id, "status": "enabled" })),
        )
        .await;
        for _ in 0..3 {
            transmitter.drain_now().await;
        }
        assert_eq!(*receiver.pushed.lock().unwrap(), if delivered { 2 } else { 3 });
        assert_eq!(status_of(jti).await.0, SsfOutboxStatus::Delivered);
        assert_eq!(status_of(later).await.0, SsfOutboxStatus::Delivered);
    }
}

/// After `failedPushOfAStreamThatCannotBeReadAfterwardsCostsNoAttempt` of the Java library.
/// After a push that failed the stream is read once more, as it may be polled by now. If it
/// cannot be read, the attempt is not counted: it might be the last one of a SET that is to be
/// fetched.
#[tokio::test]
async fn failed_push_of_a_stream_that_cannot_be_read_afterwards_costs_no_attempt() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::SystemTime;

    use easyssf_core::BoxError;
    use easyssf_transmitter::{InMemorySsfStreamStore, SsfEventStream, SsfStreamStore};

    /// Streams that cannot be read once a number of reads is used up.
    struct Streams(InMemorySsfStreamStore, Arc<AtomicI32>);
    #[async_trait::async_trait]
    impl SsfStreamStore for Streams {
        async fn find(&self, issuer: &str, stream_id: &str) -> Result<Option<SsfEventStream>, BoxError> {
            if self.1.fetch_sub(1, Ordering::SeqCst) <= 0 {
                return Err("jdbc:postgresql://db.internal/streams is away".into());
            }
            self.0.find(issuer, stream_id).await
        }

        async fn find_all(&self, issuer: &str) -> Result<Vec<SsfEventStream>, BoxError> {
            self.0.find_all(issuer).await
        }

        async fn save(&self, issuer: &str, stream: &SsfEventStream) -> Result<(), BoxError> {
            self.0.save(issuer, stream).await
        }

        async fn touch(&self, issuer: &str, stream_id: &str, at: SystemTime) -> Result<(), BoxError> {
            self.0.touch(issuer, stream_id, at).await
        }

        async fn delete(&self, issuer: &str, stream_id: &str) -> Result<bool, BoxError> {
            self.0.delete(issuer, stream_id).await
        }
    }

    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(503, ""));
    let reads_left = Arc::new(AtomicI32::new(i32::MAX));
    let mut settings = settings();
    settings.outbox.max_attempts = 1;
    let transmitter = SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .stream_store(Streams(InMemorySsfStreamStore::new(), reads_left.clone()))
        .build()
        .unwrap();
    let stream_id = create_stream(&endpoints(&transmitter), push_delivery()).await;
    publish(&transmitter).await;
    // the stream of the SET is read, and cannot be read again after the push
    reads_left.store(1, Ordering::SeqCst);
    let summary = transmitter.drain_now().await;
    reads_left.store(i32::MAX, Ordering::SeqCst);
    assert_eq!(receiver.pushed(), 1);
    assert_eq!((summary.given_up, summary.retried, summary.deferred), (0, 0, 1));
    let entry = &transmitter.outbox_entries(&stream_id).await.unwrap()[0];
    assert_eq!((entry.status, entry.attempts), (SsfOutboxStatus::Pending, 0));
    assert_eq!(
        entry.last_error.as_deref(),
        Some("the push failed and the stream could not be read")
    );
}
