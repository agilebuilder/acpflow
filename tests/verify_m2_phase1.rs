//! Independently authored phase-1 verification, derived from the approved contract.
use acpflow::{
    Error, definition::LoadedDefinition, engine::Engine, event::NewEvent, recovery,
    state::FlowStatus, store::Store,
};
use serde_json::{Value, json};
use std::{path::Path, process::Command, sync::Arc, time::Duration};

#[path = "support/independent_legacy_schema.rs"]
mod legacy_schema;
#[path = "support/independent_phase1_registration_actor.rs"]
mod registration_actor;

fn approval_file(root: &Path) -> LoadedDefinition {
    let definition = json!({
        "acpflow_version":"1", "flow":{"id":"independent-approval","contract_version":"1"},
        "runtimes":{},
        "nodes":[{"id":"review","type":"approval","input":{"template":"Review {{flow.input.request}}"},"approve_edge":"accept","reject_edge":"decline"}],
        "edges":[{"id":"enter","from":"start","to":"review"},{"id":"accept","from":"review","to":"end"},{"id":"decline","from":"review","to":"end"}]
    });
    std::fs::write(root.join("definition.json"), definition.to_string()).unwrap();
    LoadedDefinition::load(&root.join("definition.json")).unwrap()
}

fn seed(root: &Path) -> Store {
    let mut store = Store::open(&root.join("database.db")).unwrap();
    store
        .create_flow(
            "independent",
            &approval_file(root),
            &json!({"request":"a review","api_key":"synthetic-credential"}),
            root,
        )
        .unwrap();
    store
}

fn arbitrary_observation(store: &mut Store, number: usize) {
    store
        .record(NewEvent {
            event_id: format!("independent-observation-{number}"),
            flow_instance_id: "independent".into(),
            node_instance_id: None,
            kind: "usage_update".into(),
            payload: json!({"usage":{"input_tokens":number}}),
        })
        .unwrap();
}

#[test]
fn independent_parallel_claims_have_one_owner_and_disabled_consumers_keep_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    store.register_consumer("future", 2).unwrap();
    store.set_consumer_enabled("future", false).unwrap();
    arbitrary_observation(&mut store, 1);
    arbitrary_observation(&mut store, 2);
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let workers = (0..4)
        .map(|_| {
            let barrier = barrier.clone();
            let path = dir.path().join("database.db");
            std::thread::spawn(move || {
                let mut store = Store::open(&path).unwrap();
                barrier.wait();
                store.outbox_claim("local", 1).unwrap()
            })
        })
        .collect::<Vec<_>>();
    let deliveries = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].event.seq, 1);
    assert!(store.outbox_claim("future", 10).unwrap().is_empty());
    store.set_consumer_enabled("future", true).unwrap();
    let future = store.outbox_claim("future", 10).unwrap();
    assert_eq!(
        future.iter().map(|d| d.event.seq).collect::<Vec<_>>(),
        vec![2, 3]
    );
    store.verify_chain().unwrap();
}

#[test]
fn independent_order_receipts_restart_and_delay_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    arbitrary_observation(&mut store, 1);
    let batch = store.outbox_claim("local", 2).unwrap();
    assert!(matches!(
        store.outbox_ack("local", &batch[1].event.event_id, &batch[1].receipt),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store.outbox_ack("local", &batch[0].event.event_id, "invented-receipt"),
        Err(Error::Conflict)
    ));
    drop(store);
    let mut reopened = Store::open(&dir.path().join("database.db")).unwrap();
    assert!(reopened.outbox_claim("local", 128).unwrap().is_empty());
    reopened
        .outbox_ack("local", &batch[0].event.event_id, &batch[0].receipt)
        .unwrap();
    reopened
        .outbox_ack("local", &batch[0].event.event_id, &batch[0].receipt)
        .unwrap();
    reopened
        .outbox_nack("local", &batch[1].event.event_id, &batch[1].receipt)
        .unwrap();
    assert!(reopened.outbox_claim("local", 128).unwrap().is_empty());
    assert!(matches!(
        reopened.outbox_ack("local", &batch[1].event.event_id, &batch[1].receipt),
        Err(Error::Conflict)
    ));
    let db = rusqlite::Connection::open(dir.path().join("database.db")).unwrap();
    db.execute(
        "UPDATE outbox SET next_attempt_at=0 WHERE status='pending'",
        [],
    )
    .unwrap();
    let next = reopened.outbox_claim("local", 1).unwrap().pop().unwrap();
    assert_eq!(next.event.event_id, batch[1].event.event_id);
    assert_ne!(next.receipt, batch[1].receipt);
    reopened
        .outbox_ack("local", &next.event.event_id, &next.receipt)
        .unwrap();
    assert!(reopened.outbox_claim("local", 1).unwrap().is_empty());
}

#[test]
fn independent_dead_is_skipped_but_old_retry_cannot_reset_new_cycle() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    arbitrary_observation(&mut store, 1);
    let db = rusqlite::Connection::open(dir.path().join("database.db")).unwrap();
    let first_id = store.events(None).unwrap()[0].event_id.clone();
    for cycle in 1..=2 {
        for _ in 0..8 {
            db.execute(
                "UPDATE outbox SET next_attempt_at=0 WHERE status='pending'",
                [],
            )
            .unwrap();
            let item = store.outbox_claim("local", 1).unwrap().pop().unwrap();
            assert_eq!(item.event.event_id, first_id);
            store
                .outbox_nack("local", &item.event.event_id, &item.receipt)
                .unwrap();
        }
        let dead = store.outbox_dead("local").unwrap();
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].cycle, cycle);
        if cycle == 1 {
            let later = store.outbox_claim("local", 1).unwrap().pop().unwrap();
            assert_eq!(later.event.seq, 2);
            store
                .outbox_ack("local", &later.event.event_id, &later.receipt)
                .unwrap();
            store.outbox_retry("local", &first_id, 1).unwrap();
        } else {
            store.outbox_retry("local", &first_id, 1).unwrap();
            assert_eq!(store.outbox_dead("local").unwrap()[0].cycle, 2);
        }
    }
    assert_eq!(
        store
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "OutboxDeadLettered")
            .count(),
        2
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    recovery::scan(&store).unwrap();
}

#[test]
fn independent_reference_deletion_is_not_repaired_and_new_consumers_are_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    store.register_consumer("another", 1).unwrap();
    assert!(matches!(
        store.register_consumer("another", 2),
        Err(Error::Conflict)
    ));
    let db = rusqlite::Connection::open(dir.path().join("database.db")).unwrap();
    db.execute("DELETE FROM outbox WHERE consumer_id='another'", [])
        .unwrap();
    assert!(matches!(
        store.outbox_claim("local", 1),
        Err(Error::Corrupt)
    ));
    assert!(matches!(
        Store::open(&dir.path().join("database.db")),
        Err(Error::Corrupt)
    ));
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM outbox WHERE consumer_id='another'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_enqueue_failure_rolls_back_event_and_node_transition() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    store.before_projection(|transaction| {
        transaction.execute_batch("CREATE TRIGGER independent_fail BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    });
    assert!(matches!(
        store.start_node("independent:review", "Review a review"),
        Err(Error::Storage)
    ));
    assert_eq!(store.events(None).unwrap().len(), 1);
    assert_eq!(
        store.node("independent:review").unwrap().status,
        acpflow::state::NodeStatus::Pending
    );
    store.verify_chain().unwrap();
    store
        .start_node("independent:review", "Review a review")
        .unwrap();
}

#[tokio::test]
async fn independent_decisions_cancel_races_and_utf8_limit() {
    for cancel_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let store = seed(dir.path());
        let engine = Engine::new(store, Arc::new(|_| Ok(())));
        assert_eq!(
            engine.drive("independent").await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let mut store = Store::open(&dir.path().join("database.db")).unwrap();
        let request = store.pending_approvals(None).unwrap().pop().unwrap();
        let oversized = "界".repeat(1366);
        assert!(matches!(
            store.decide("independent:review", None, true, &oversized),
            Err(Error::Configuration)
        ));
        if !cancel_first {
            store
                .decide(
                    "independent:review",
                    Some(&request.request_id),
                    true,
                    "comment",
                )
                .unwrap();
        }
        store
            .terminate("independent", FlowStatus::Cancelled, "external_cancel")
            .unwrap();
        if cancel_first {
            assert!(matches!(
                store.decide(
                    "independent:review",
                    Some(&request.request_id),
                    true,
                    "comment"
                ),
                Err(Error::Conflict)
            ));
        } else {
            assert!(
                !store
                    .decide(
                        "independent:review",
                        Some(&request.request_id),
                        true,
                        "comment"
                    )
                    .unwrap()
                    .inserted
            );
            assert!(matches!(
                store.decide(
                    "independent:review",
                    Some(&request.request_id),
                    false,
                    "comment"
                ),
                Err(Error::Conflict)
            ));
        }
        assert_eq!(
            engine.drive("independent").await.unwrap().status,
            FlowStatus::Cancelled
        );
        assert!(
            !store
                .events(None)
                .unwrap()
                .iter()
                .any(|e| e.kind == "NodeComplete")
        );
        recovery::scan(&store).unwrap();
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn independent_wait_resumes_with_frozen_definition_and_keeps_comments_private() {
    for approve in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::new(seed(dir.path()), Arc::new(|_| Ok(())));
        engine.drive("independent").await.unwrap();
        engine.shutdown().await;
        drop(engine);
        std::fs::write(dir.path().join("definition.json"), "changed invalid source").unwrap();
        let mut store = Store::open(&dir.path().join("database.db")).unwrap();
        store
            .decide(
                "independent:review",
                None,
                approve,
                "synthetic-private-comment",
            )
            .unwrap();
        assert!(
            !store
                .decide(
                    "independent:review",
                    None,
                    approve,
                    "synthetic-private-comment"
                )
                .unwrap()
                .inserted
        );
        assert!(matches!(
            store.decide("independent:review", None, approve, "different-comment"),
            Err(Error::Conflict)
        ));
        let engine = Engine::new(store, Arc::new(|_| Ok(())));
        let outcome = engine.drive("independent").await.unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
        let output = outcome.output.unwrap();
        assert_eq!(output.structured["approved"], approve);
        assert_eq!(output.usage.input_tokens, Some(0));
        let mut store = Store::open(&dir.path().join("database.db")).unwrap();
        let mut seen = 0;
        loop {
            let deliveries = store.outbox_claim("local", 128).unwrap();
            if deliveries.is_empty() {
                break;
            }
            for delivery in deliveries {
                let serialized = serde_json::to_string(&delivery).unwrap();
                assert!(!serialized.contains("synthetic-private-comment"));
                assert!(!serialized.contains("synthetic-credential"));
                store
                    .outbox_ack("local", &delivery.event.event_id, &delivery.receipt)
                    .unwrap();
                seen += 1;
            }
        }
        assert_eq!(seen, store.events(None).unwrap().len());
        engine.shutdown().await;
    }
}

#[test]
fn independent_cli_rejects_ambiguous_flags_and_cross_process_decision_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let definition = approval_file(dir.path());
    drop(definition);
    std::fs::write(
        dir.path().join("input.json"),
        json!({"request":"CLI review"}).to_string(),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_acpflow");
    let base = ["--db", dir.path().join("database.db").to_str().unwrap()].map(String::from);
    let run = Command::new(binary)
        .args([
            "run",
            dir.path().join("definition.json").to_str().unwrap(),
            "--input",
            dir.path().join("input.json").to_str().unwrap(),
            "--workspace",
            dir.path().join("work").to_str().unwrap(),
            "--id",
            "cli",
        ])
        .args(&base)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let listing = Command::new(binary)
        .arg("approvals")
        .args(&base)
        .output()
        .unwrap();
    let request: Value = serde_json::from_slice(&listing.stdout).unwrap();
    assert_eq!(request["node_instance_id"], "cli:review");
    for flags in [
        vec!["--approve", "--reject"],
        vec!["--approve", "--approve"],
        vec![],
    ] {
        assert!(
            !Command::new(binary)
                .args(["decide", "--node", "cli:review"])
                .args(&base)
                .args(flags)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    assert!(
        Command::new(binary)
            .args(["decide", "--node", "cli:review", "--reject"])
            .args(&base)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new(binary)
            .args(["resume", "--id", "cli"])
            .args(&base)
            .output()
            .unwrap()
            .status
            .success()
    );
    let store = Store::open(&dir.path().join("database.db")).unwrap();
    assert_eq!(store.flow("cli").unwrap().status, FlowStatus::Succeeded);
    assert_eq!(
        store
            .node("cli:review")
            .unwrap()
            .output_envelope
            .as_ref()
            .unwrap()
            .structured["decision"],
        "rejected"
    );
}

#[tokio::test]
async fn independent_persistent_wait_and_decision_gap_do_not_consume_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    store
        .start_node("independent:review", "Review a review")
        .unwrap();
    let request = store
        .request_human(
            "independent:review",
            "approval",
            &json!({"body":"Review a review"}),
        )
        .unwrap();
    let before = store.active_elapsed("independent:review").unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(before, store.active_elapsed("independent:review").unwrap());
    store
        .decide("independent:review", Some(&request.request_id), true, "")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(before, store.active_elapsed("independent:review").unwrap());
}

#[tokio::test]
async fn independent_crash_after_retry_scheduled_does_not_reject_old_session_owner() {
    let dir = tempfile::tempdir().unwrap();
    let flow = json!({"acpflow_version":"1","flow":{"id":"retry-owner","contract_version":"1"},"runtimes":{"one":{"command":"not-invoked","args":[],"idle_ttl":"5m"}},"nodes":[{"id":"task","type":"agent","runtime":"one","input":{"template":"work"},"output_contract":{"structured":"none"},"limits":{"retry":{"max_attempts":2}}}],"edges":[{"id":"entry","from":"start","to":"task"},{"id":"done","from":"task","to":"end"}]});
    std::fs::write(dir.path().join("agent.json"), flow.to_string()).unwrap();
    let definition = LoadedDefinition::load(&dir.path().join("agent.json")).unwrap();
    let engine = Engine::new(
        Store::open(&dir.path().join("database.db")).unwrap(),
        Arc::new(|_| Ok(())),
    );
    engine
        .create("retry", &definition, &json!({}), dir.path())
        .unwrap();
    engine.shutdown().await;
    drop(engine);
    let mut store = Store::open(&dir.path().join("database.db")).unwrap();
    store.start_node("retry:task", "work").unwrap();
    store
        .set_session("retry:task", "attempt-one-session", 1)
        .unwrap();
    store
        .fail_node(
            "retry:task",
            acpflow::state::ErrorClass::Transient,
            "controlled_connection_loss",
        )
        .unwrap();
    store.retry_node("retry:task", 2).unwrap();
    drop(store); // model a crash before attempt-two's new SessionReady.
    let reopened = Store::open(&dir.path().join("database.db")).unwrap();
    let action = recovery::scan(&reopened);
    assert!(
        action.is_ok(),
        "old attempt session metadata must not corrupt a valid retried node: {action:?}"
    );
}

#[test]
fn independent_legacy_v2_migration_keeps_event_and_snapshot_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("database.db");
    let definition = json!({"acpflow_version":"1","flow":{"id":"independent-legacy","contract_version":"1"},"runtimes":{"r":{"command":"independent-never-started"}},"nodes":[{"id":"review","type":"agent","runtime":"r","input":{"template":"Review {{flow.input.request}}"},"output_contract":{"structured":"none"}}],"edges":[{"id":"enter","from":"start","to":"review"},{"id":"done","from":"review","to":"end"}]});
    std::fs::write(dir.path().join("legacy.json"), definition.to_string()).unwrap();
    let definition = LoadedDefinition::load(&dir.path().join("legacy.json")).unwrap();
    legacy_schema::seed_pending(
        &db_path,
        2,
        &definition,
        "independent",
        &json!({"request":"a review","api_key":"synthetic-credential"}),
        dir.path(),
        &[NewEvent {
            event_id: "independent-observation-7".into(),
            flow_instance_id: "independent".into(),
            node_instance_id: None,
            kind: "usage_update".into(),
            payload: json!({"usage":{"input_tokens":7}}),
        }],
    );
    let store = Store::open_read_only(&db_path).unwrap();
    let original = store
        .events(None)
        .unwrap()
        .iter()
        .map(|e| e.hash.clone())
        .collect::<Vec<_>>();
    drop(store);
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let before: String = db
        .query_row("SELECT definition_snapshot FROM flow_instances", [], |r| {
            r.get(0)
        })
        .unwrap();
    let old_rows = legacy_schema::rows(&db_path);
    let old_schema = legacy_schema::schema(&db_path);
    let mut migrated = Store::open(&dir.path().join("database.db")).unwrap();
    assert_eq!(
        migrated
            .events(None)
            .unwrap()
            .iter()
            .map(|e| e.hash.clone())
            .collect::<Vec<_>>(),
        original
    );
    assert_eq!(
        db.query_row("SELECT definition_snapshot FROM flow_instances", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap(),
        before
    );
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        9
    );
    let after = legacy_schema::rows(&db_path);
    for (name, rows) in old_rows {
        assert_eq!(after.get(&name), Some(&rows));
    }
    let after_schema = legacy_schema::schema(&db_path);
    assert!(old_schema.iter().all(|row| after_schema.contains(row)));
    assert_eq!(migrated.outbox_claim("local", 128).unwrap().len(), 2);
    recovery::scan(&migrated).unwrap();
}

#[test]
fn independent_raw_event_identity_survives_redaction_before_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    let event = NewEvent {
        event_id: "same-source-event".into(),
        flow_instance_id: "independent".into(),
        node_instance_id: None,
        kind: "usage_update".into(),
        payload: json!({"api_key":"first-synthetic-secret"}),
    };
    assert!(store.record(event.clone()).unwrap().inserted);
    assert!(!store.record(event.clone()).unwrap().inserted);
    let mut conflicting = event;
    conflicting.payload["api_key"] = json!("other-synthetic-secret");
    assert!(matches!(store.record(conflicting), Err(Error::Conflict)));
    let deliveries = store.outbox_claim("local", 128).unwrap();
    assert_eq!(deliveries.len(), 2);
    let text = serde_json::to_string(&deliveries).unwrap();
    assert!(!text.contains("first-synthetic-secret"));
    assert!(!text.contains("other-synthetic-secret"));
}

#[test]
fn independent_consumer_registration_racing_appends_cannot_lose_coverage() {
    registration_actor::run_parent();
}

#[tokio::test]
async fn independent_missing_human_state_is_corrupt_and_never_reexecutes() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::new(seed(dir.path()), Arc::new(|_| Ok(())));
    engine.drive("independent").await.unwrap();
    engine.shutdown().await;
    drop(engine);
    let db = rusqlite::Connection::open(dir.path().join("database.db")).unwrap();
    db.execute("DELETE FROM human_requests", []).unwrap();
    let store = Store::open(&dir.path().join("database.db")).unwrap();
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    assert_eq!(
        store
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "NodeStart")
            .count(),
        1
    );
}

#[test]
fn independent_expired_leases_enter_dead_even_after_terminal_flow() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = seed(dir.path());
    store
        .terminate("independent", FlowStatus::Cancelled, "external_cancel")
        .unwrap();
    let db = rusqlite::Connection::open(dir.path().join("database.db")).unwrap();
    let mut receipts = Vec::new();
    for _ in 0..8 {
        db.execute(
            "UPDATE outbox SET next_attempt_at=0 WHERE status='pending'",
            [],
        )
        .unwrap();
        let delivery = store.outbox_claim("local", 1).unwrap().pop().unwrap();
        receipts.push(delivery.receipt);
        db.execute(
            "UPDATE outbox SET lease_until=0 WHERE status='inflight'",
            [],
        )
        .unwrap();
        store.outbox_tick().unwrap();
    }
    let dead = store.outbox_dead("local").unwrap();
    assert_eq!(dead.len(), 1);
    assert!(matches!(
        store.outbox_ack("local", &dead[0].event_id, receipts.last().unwrap()),
        Err(Error::Conflict)
    ));
    assert_eq!(
        store.flow("independent").unwrap().status,
        FlowStatus::Cancelled
    );
    assert!(
        store
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "OutboxDeadLettered")
            .all(|e| e.payload["_engine_audit_only"] == true)
    );
    recovery::scan(&store).unwrap();
}
