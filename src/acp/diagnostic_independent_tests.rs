//! Independent contract controls; synthetic SDK errors and synchronous sinks only.
use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio_util::sync::CancellationToken;

fn identity() -> uuid::Uuid {
    uuid::Uuid::parse_str("8f78b09e-e2b7-4a28-b8e1-77592b911e14").unwrap()
}
fn noop() -> EventSink {
    Arc::new(|_, _| Ok(()))
}
fn capture() -> Arc<Mutex<Capture>> {
    Arc::new(Mutex::new(Capture {
        sink: noop(),
        text: String::new(),
        accumulate: false,
        session_id: None,
        failure: None,
        permission_handler: None,
        #[cfg(feature = "integration")]
        integration_write_fence: None,
        #[cfg(feature = "integration")]
        question_handler: None,
        #[cfg(feature = "integration")]
        question_replay: false,
        suspend: CancellationToken::new(),
        write_grants: Default::default(),
    }))
}
fn diagnostic() -> Diagnostic {
    Diagnostic::rpc(
        &identity(),
        Phase::Prompt,
        &agent_client_protocol::Error::new(-32603, "synthetic"),
    )
}
fn scope() -> Arc<Scope> {
    #[cfg(not(target_os = "macos"))]
    {
        Scope::new(uuid::Uuid::new_v4().to_string()).unwrap()
    }
    #[cfg(target_os = "macos")]
    {
        Scope::new_mac(uuid::Uuid::new_v4().to_string(), CancellationToken::new()).unwrap()
    }
}
fn retire(scope: &Arc<Scope>) {
    scope.seal().unwrap();
    scope.unregister().unwrap();
}

#[test]
fn independent_rpc_content_cannot_influence_safe_payload_or_forge_origin() {
    let first = agent_client_protocol::Error::new(-32603, "PRIVATE_MESSAGE_雪".repeat(4000))
        .data(json!({"reason":"incoming_transport_closed","secret":"PRIVATE_DATA_A"}));
    let second = agent_client_protocol::Error::new(-32603, "entirely different")
        .data(json!({"reason":"connection_terminated","secret":"PRIVATE_DATA_B"}));
    let a = Diagnostic::rpc(&identity(), Phase::Prompt, &first)
        .payload()
        .unwrap();
    let b = Diagnostic::rpc(&identity(), Phase::Prompt, &second)
        .payload()
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(a["category"], "rpc_or_sdk_error");
    assert_eq!(a["rpc_code"], -32603);
    assert!(!serde_json::to_string(&a).unwrap().contains("PRIVATE"));
    assert!(serde_json::to_vec(&a).unwrap().len() <= 1024);
}

#[test]
fn independent_only_the_eight_fixed_rpc_codes_can_survive() {
    for code in [
        -32700, -32600, -32601, -32602, -32603, -32800, -32000, -32002,
    ] {
        let value = Diagnostic::rpc(
            &identity(),
            Phase::ResumeSession,
            &agent_client_protocol::Error::new(code, "ignored"),
        )
        .payload()
        .unwrap();
        assert_eq!(value["rpc_code"], code);
        assert_eq!(value["rpc_code_state"], "known");
        assert_eq!(control_payload(&value), Some(value));
    }
    for code in [i32::MIN, -32001, 0, 982341, i32::MAX] {
        let value = Diagnostic::rpc(
            &identity(),
            Phase::Prompt,
            &agent_client_protocol::Error::new(code, "ignored"),
        )
        .payload()
        .unwrap();
        assert!(value["rpc_code"].is_null());
        assert_eq!(value["rpc_code_state"], "other");
        assert_eq!(control_payload(&value), Some(value));
    }
}

#[test]
fn independent_selected_owner_result_keeps_phase_and_never_invents_exit_zero() {
    for initialized in [false, true] {
        for result in [
            Ok(()),
            Err(agent_client_protocol::Error::new(-32602, "ignored")),
        ] {
            let value = Diagnostic::connection(&identity(), initialized, result)
                .payload()
                .unwrap();
            assert_eq!(
                value["phase"],
                if initialized {
                    "connection_owner"
                } else {
                    "initialize_ready"
                }
            );
            assert_eq!(value["termination_trigger"], "connection_completed");
            assert!(value["native_exit_code"].is_null() && value["owned_wait_result"].is_null());
        }
    }
    for result in [Ok(()), Err(Error::Storage)] {
        let success = result.is_ok();
        let value = Diagnostic::wait(&identity(), &result).payload().unwrap();
        assert_eq!(value["termination_trigger"], "owned_wait_completed");
        assert_eq!(
            value["owned_wait_result"],
            if success { "ok" } else { "error" }
        );
        assert!(value["native_exit_code"].is_null() && value["rpc_code"].is_null());
    }
    let stopped = Diagnostic::stop(&identity()).payload().unwrap();
    assert_eq!(stopped["termination_trigger"], "stop_signalled");
    assert_eq!(stopped["category"], "local_stop");
}

#[test]
fn independent_existing_callback_failure_prevents_any_new_sink_write() {
    let capture = capture();
    capture.lock().unwrap().failure = Some(Error::Storage);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let sink: EventSink = Arc::new(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
        Err(Error::Workspace)
    });
    assert!(matches!(
        resolve(&capture, None, &sink, Some(&diagnostic())),
        Err(Error::Storage)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn independent_callback_arriving_inside_unlocked_sink_wins_over_its_result() {
    for sink_error in [false, true] {
        let capture = capture();
        let shared = capture.clone();
        let sink: EventSink = Arc::new(move |_, _| {
            shared
                .try_lock()
                .expect("Capture lock must be released across sink")
                .failure = Some(Error::Storage);
            if sink_error {
                Err(Error::Workspace)
            } else {
                Ok(())
            }
        });
        assert!(matches!(
            resolve(&capture, None, &sink, Some(&diagnostic())),
            Err(Error::Storage)
        ));
        assert!(
            capture.lock().unwrap().failure.is_none(),
            "final take is the precedence point"
        );
    }
}

#[test]
fn independent_admitted_sink_errors_remain_errors_including_agent_cancelled() {
    for injected in [false, true] {
        let scope = injected.then(scope);
        let sink: EventSink = Arc::new(|_, _| Err(Error::AgentCancelled));
        assert!(matches!(
            resolve(&capture(), scope.as_ref(), &sink, Some(&diagnostic())),
            Err(Error::AgentCancelled)
        ));
        if let Some(scope) = scope {
            retire(&scope);
        }
    }
}

#[test]
fn independent_sealed_gate_suppresses_only_diagnostic_without_calling_raw_sink() {
    let scope = scope();
    scope.seal().unwrap();
    let sink: EventSink = Arc::new(|_, _| panic!("sealed gate must not call sink"));
    assert!(matches!(
        deliver(Some(&scope), &sink, &diagnostic()),
        Ok(Delivery::SuppressedScopeClosed)
    ));
    assert!(resolve(&capture(), Some(&scope), &sink, Some(&diagnostic())).is_ok());
    scope.unregister().unwrap();
}

#[test]
fn independent_admitted_lease_survives_seal_without_reopening_gate() {
    let scope = scope();
    let during = scope.clone();
    let sink: EventSink = Arc::new(move |_, _| {
        during.seal().unwrap();
        assert!(matches!(during.enter(), Err(Error::AgentCancelled)));
        assert!(
            matches!(during.unregister(), Err(Error::Transition)),
            "admitted diagnostic lease remains held"
        );
        Ok(())
    });
    assert!(matches!(
        deliver(Some(&scope), &sink, &diagnostic()),
        Ok(Delivery::Delivered)
    ));
    scope.unregister().unwrap();
}

#[test]
fn independent_control_restore_refuses_extra_keys_bad_identity_or_fabricated_numbers() {
    let value = diagnostic().payload().unwrap();
    assert_eq!(control_payload(&value), Some(value.clone()));
    for (key, bad) in [
        ("message", json!("PRIVATE")),
        ("schema_version", json!(2)),
        (
            "connection_id",
            json!("8F78B09E-E2B7-4A28-B8E1-77592B911E14"),
        ),
        ("native_exit_code", json!(0)),
        ("rpc_code", json!(777)),
        ("rpc_code_state", json!("other")),
        ("category", json!("private_dynamic_category")),
    ] {
        let mut modified = value.clone();
        modified[key] = bad;
        assert!(
            control_payload(&modified).is_none(),
            "accepted malformed field {key}"
        );
    }
    for field in [
        "rpc_code",
        "termination_trigger",
        "owned_wait_result",
        "native_exit_code",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            control_payload(&missing).is_none(),
            "closed DTO missing {field}"
        );
    }
}

#[test]
fn independent_payload_enforces_byte_limit_even_for_internal_invalid_construction() {
    let mut value = diagnostic();
    value.connection_id = "X".repeat(1024);
    assert!(matches!(value.payload(), Err(Error::Storage)));
}

#[tokio::test(start_paused = true)]
async fn independent_ready_keeps_exact_thirty_seconds_and_distinguishes_sender_close() {
    use super::super::client::wait_ready;
    use std::time::Duration;
    use tokio::sync::oneshot;

    let (sender, receiver) = oneshot::channel::<()>();
    let waiting = tokio::spawn(wait_ready(receiver));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(29_999)).await;
    tokio::task::yield_now().await;
    assert!(
        !waiting.is_finished(),
        "29.999s cannot consume the original thirty seconds"
    );
    sender.send(()).unwrap();
    assert!(matches!(waiting.await.unwrap(), Ok(())));

    let (sender, receiver) = oneshot::channel::<()>();
    let waiting = tokio::spawn(wait_ready(receiver));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(29_999)).await;
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(matches!(
        waiting.await.unwrap(),
        Err(Category::LocalReadyTimeout)
    ));
    drop(sender);

    let (sender, receiver) = oneshot::channel::<()>();
    drop(sender);
    let before = tokio::time::Instant::now();
    assert!(matches!(
        wait_ready(receiver).await,
        Err(Category::LocalReadyClosed)
    ));
    assert_eq!(
        tokio::time::Instant::now(),
        before,
        "sender closure is not a timer expiry"
    );
}

#[test]
fn independent_same_owner_exit_block_refuses_failed_cleanup_and_keeps_best_effort_once() {
    use super::super::client::emit_exit;
    for sink_fails in [false, true] {
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let sink: EventSink = Arc::new(move |kind, payload| {
            captured.lock().unwrap().push((kind.to_owned(), payload));
            if sink_fails {
                Err(Error::Storage)
            } else {
                Ok(())
            }
        });
        emit_exit(false, 77, &diagnostic(), &sink);
        assert!(
            events.lock().unwrap().is_empty(),
            "cleanup failure cannot become an exit event"
        );
        emit_exit(true, 77, &diagnostic(), &sink);
        emit_exit(false, 77, &diagnostic(), &sink);
        let rows = events.lock().unwrap();
        assert_eq!(rows.len(), 1, "original best-effort write is never retried");
        assert_eq!(rows[0].0, "process_exit");
        assert_eq!(rows[0].1["pid"], 77);
        assert!(rows[0].1["connection_diagnostic"]["native_exit_code"].is_null());
    }
    let payloads = Arc::new(Mutex::new(Vec::new()));
    let target = payloads.clone();
    let sink: EventSink = Arc::new(move |_, payload| {
        target.lock().unwrap().push(payload);
        Ok(())
    });
    let mut invalid = diagnostic();
    invalid.connection_id = "X".repeat(1024);
    emit_exit(true, 88, &invalid, &sink);
    assert_eq!(
        *payloads.lock().unwrap(),
        vec![json!({"pid":88})],
        "bad optional metadata cannot erase original cleanup evidence"
    );
}
