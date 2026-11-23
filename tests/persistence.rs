use acpflow::{
    Error,
    definition::LoadedDefinition,
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    event::{GENESIS, NewEvent},
    recovery::{self, RecoveryAction},
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::{Store, node_instance_id},
};
use serde_json::json;
use std::path::Path;

fn definition() -> LoadedDefinition {
    LoadedDefinition::load(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml"),
    )
    .unwrap()
}
fn create(path: &Path, id: &str) -> Store {
    let mut store = Store::open(path).unwrap();
    store
        .create_flow(
            id,
            &definition(),
            &json!({"text":"synthetic task"}),
            path.parent().unwrap(),
        )
        .unwrap();
    store
}
fn output(node: &str, attempt: u32) -> Envelope {
    Envelope::normalize(
        EnvelopeMeta {
            node_id: node.into(),
            attempt,
            events_ref: "outbox://test".into(),
            started_at: "start".into(),
            finished_at: "end".into(),
        },
        "controlled answer".into(),
        StopReason::EndTurn,
        Usage {
            input_tokens: Some(2),
            output_tokens: Some(3),
            cache_read_tokens: Some(4),
            cache_write_tokens: None,
        },
        None,
    )
    .unwrap()
}

#[test]
fn three_tables_and_atomic_idempotent_transitions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "flow1");
    let connection = rusqlite::Connection::open(&path).unwrap();
    let tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 25); // Original twelve plus eleven schema008 and two schema009 projections.
    let node = node_instance_id("flow1", "check");
    assert!(store.start_node(&node, "frozen input").unwrap().drive);
    assert!(!store.start_node(&node, "frozen input").unwrap().inserted);
    assert!(matches!(
        store.start_node(&node, "changed input"),
        Err(Error::Conflict)
    ));
    let envelope = output("check", 1);
    assert!(store.complete_node(&node, &envelope).unwrap().inserted);
    assert!(!store.complete_node(&node, &envelope).unwrap().inserted);
    assert_eq!(store.events(None).unwrap().len(), 3);
    assert_eq!(store.events(None).unwrap()[0].prev_hash, GENESIS);
    store.verify_chain().unwrap();
    assert!(
        connection
            .execute("UPDATE event_log SET kind='tampered'", [])
            .is_err()
    );
    assert!(connection.execute("DELETE FROM event_log", []).is_err());
    let status: String = connection
        .query_row(
            "SELECT status FROM flow_instances WHERE id='flow1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(status, "running");
}

#[test]
fn recovery_reuses_completed_envelopes_and_keeps_unfinished_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "recover");
    let node = node_instance_id("recover", "check");
    assert_eq!(
        recovery::scan(&store).unwrap()[0].1,
        RecoveryAction::Schedule {
            node_instance_id: node.clone()
        }
    );
    store.start_node(&node, "frozen input").unwrap();
    store.set_session(&node, "session-id", 1).unwrap();
    assert_eq!(
        recovery::scan(&store).unwrap()[0].1,
        RecoveryAction::Resume {
            node_instance_id: node.clone(),
            attempt: 1
        }
    );
    store.complete_node(&node, &output("check", 1)).unwrap();
    drop(store);
    let mut store = Store::open(&path).unwrap();
    assert_eq!(
        recovery::scan(&store).unwrap()[0].1,
        RecoveryAction::Advance {
            node_instance_id: node.clone()
        }
    );
    assert_eq!(
        store.node(&node).unwrap().resume_token.as_deref(),
        Some("session-id")
    );
    store
        .advance(&node, "route", json!({"edge":"checked"}))
        .unwrap();
    assert_eq!(store.node(&node).unwrap().status, NodeStatus::Succeeded);
    assert!(
        !store
            .advance(&node, "route", json!({"edge":"checked"}))
            .unwrap()
            .drive
    );
    let actions = recovery::scan(&store).unwrap();
    assert_eq!(
        actions[0].1,
        RecoveryAction::Schedule {
            node_instance_id: node_instance_id("recover", "route")
        }
    );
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
fn retry_only_transient_preserves_input_and_terminal_flow_cannot_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "retry");
    let node = node_instance_id("retry", "check");
    store.start_node(&node, "same input").unwrap();
    store
        .fail_node(&node, ErrorClass::Transient, "pipe_closed")
        .unwrap();
    store.retry_node(&node, 2).unwrap();
    assert_eq!(store.node(&node).unwrap().attempt, 2);
    assert!(matches!(
        store.start_node(&node, "different"),
        Err(Error::Conflict)
    ));
    store.start_node(&node, "same input").unwrap();
    store
        .fail_node(&node, ErrorClass::Permanent, "denied")
        .unwrap();
    assert!(matches!(store.retry_node(&node, 3), Err(Error::Transition)));
    store
        .terminate("retry", FlowStatus::Failed, "permanent")
        .unwrap();
    let count = store.events(None).unwrap().len();
    store
        .terminate("retry", FlowStatus::Cancelled, "late cancel")
        .unwrap();
    assert_eq!(store.flow("retry").unwrap().status, FlowStatus::Failed);
    assert_eq!(store.events(None).unwrap().len(), count + 1);
    assert!(recovery::scan(&store).unwrap().is_empty());
    assert!(store.completed_outputs("retry").unwrap().is_empty());
}

#[test]
fn hash_tampering_and_tail_truncation_are_detected() {
    for delete in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut store = create(&path, "tamper");
        store
            .start_node(&node_instance_id("tamper", "check"), "frozen")
            .unwrap();
        drop(store);
        let connection = rusqlite::Connection::open(&path).unwrap();
        if delete {
            connection.execute_batch("DROP TRIGGER event_log_no_delete; DELETE FROM outbox WHERE seq=(SELECT max(seq) FROM event_log); DELETE FROM event_log WHERE seq=(SELECT max(seq) FROM event_log);").unwrap();
        } else {
            connection.execute_batch("DROP TRIGGER event_log_no_update; UPDATE event_log SET payload='{}' WHERE seq=1;").unwrap();
        }
        assert!(matches!(Store::open(&path), Err(Error::Corrupt)));
    }
}

#[test]
fn concurrent_duplicate_drive_is_once_and_driver_lock_is_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let store = create(&path, "concurrent");
    let lock = store.lock_flow("concurrent").unwrap();
    let other = Store::open(&path).unwrap();
    assert!(matches!(other.lock_flow("concurrent"), Err(Error::Busy)));
    drop(lock);
    assert!(other.lock_flow("concurrent").is_ok());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut store = Store::open(&path).unwrap();
                store
                    .start_node(&node_instance_id("concurrent", "check"), "one snapshot")
                    .unwrap()
                    .drive
            })
        })
        .collect();
    let drives = threads
        .into_iter()
        .map(|t| usize::from(t.join().unwrap()))
        .sum::<usize>();
    assert_eq!(drives, 1);
    store.verify_chain().unwrap();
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
fn log_redaction_does_not_destroy_frozen_input_or_hide_content_collisions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "private");
    let node = node_instance_id("private", "check");
    store.start_node(&node, "api_key=SECRET-ONE").unwrap();
    assert_eq!(
        store.node(&node).unwrap().input_snapshot.as_deref(),
        Some("api_key=SECRET-ONE")
    );
    let trace = NewEvent {
        event_id: "private:trace".into(),
        flow_instance_id: "private".into(),
        node_instance_id: Some(node),
        kind: "session_update".into(),
        payload: json!({"text":"SECRET-ONE","api_key":"SECRET-TWO","usage":{"input_tokens":2}}),
    };
    store.record(trace.clone()).unwrap();
    assert!(!store.record(trace.clone()).unwrap().inserted);
    let mut changed = trace;
    changed.payload["text"] = json!("SECRET-THREE");
    assert!(matches!(store.record(changed), Err(Error::Conflict)));
    let log = serde_json::to_string(&store.events(None).unwrap()).unwrap();
    for secret in ["SECRET-ONE", "SECRET-TWO", "SECRET-THREE"] {
        assert!(!log.contains(secret));
    }
    assert!(log.contains("input_tokens"));
    assert!(matches!(
        store.record(NewEvent {
            event_id: "illegal".into(),
            flow_instance_id: "private".into(),
            node_instance_id: None,
            kind: "NodeComplete".into(),
            payload: json!({})
        }),
        Err(Error::Transition)
    ));
}

#[test]
fn corruption_in_input_or_completed_snapshot_never_causes_reexecution() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "corrupt");
    let node = node_instance_id("corrupt", "check");
    store.start_node(&node, "frozen").unwrap();
    store.complete_node(&node, &output("check", 1)).unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE node_instances SET output_envelope=NULL WHERE id=?1",
            [&node],
        )
        .unwrap();
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
}

#[test]
fn prior_completed_snapshot_and_workspace_corruption_are_rejected() {
    for workspace in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut store = create(&path, "prior");
        let node = node_instance_id("prior", "check");
        store.start_node(&node, "snapshot").unwrap();
        store.complete_node(&node, &output("check", 1)).unwrap();
        store.advance(&node, "route", json!({})).unwrap();
        let connection = rusqlite::Connection::open(&path).unwrap();
        if workspace {
            connection
                .execute(
                    "UPDATE flow_instances SET workspace='changed' WHERE id='prior'",
                    [],
                )
                .unwrap();
        } else {
            connection
                .execute(
                    "UPDATE node_instances SET output_envelope=NULL WHERE id='prior:check'",
                    [],
                )
                .unwrap();
            assert!(matches!(
                store.completed_outputs("prior"),
                Err(Error::Corrupt)
            ));
        }
        assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    }
}

#[test]
fn removed_or_downgraded_history_is_not_silently_discarded() {
    for remove in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut store = create(&path, "history");
        store.start_node("history:check", "snapshot").unwrap();
        store
            .complete_node("history:check", &output("check", 1))
            .unwrap();
        store.advance("history:check", "route", json!({})).unwrap();
        let connection = rusqlite::Connection::open(&path).unwrap();
        if remove {
            connection
                .execute("DELETE FROM node_instances WHERE id='history:check'", [])
                .unwrap();
        } else {
            connection
                .execute(
                    "UPDATE node_instances SET status='pending' WHERE id='history:check'",
                    [],
                )
                .unwrap();
        }
        assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
        assert!(matches!(
            store.completed_outputs("history"),
            Err(Error::Corrupt)
        ));
    }
}

#[test]
fn complete_event_repairs_current_projection_without_another_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "repair");
    store.start_node("repair:check", "snapshot").unwrap();
    store
        .complete_node("repair:check", &output("check", 1))
        .unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE node_instances SET status='running' WHERE id='repair:check'",
            [],
        )
        .unwrap();
    assert_eq!(
        recovery::scan(&store).unwrap()[0].1,
        RecoveryAction::Advance {
            node_instance_id: "repair:check".into()
        }
    );
    store.advance("repair:check", "route", json!({})).unwrap();
    assert_eq!(
        store.node("repair:check").unwrap().status,
        NodeStatus::Succeeded
    );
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
fn projection_identity_attempt_and_cursor_tampering_are_rejected() {
    for statement in [
        "UPDATE node_instances SET node_id='dev' WHERE id='identity:check'",
        "UPDATE node_instances SET attempt=2 WHERE id='identity:check'",
        "UPDATE flow_instances SET current_node_ids='[\"identity:check\"]' WHERE id='identity'",
        "UPDATE flow_instances SET def_id='different' WHERE id='identity'",
        "UPDATE flow_instances SET contract_version='999' WHERE id='identity'",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut store = create(&path, "identity");
        store.start_node("identity:check", "snapshot").unwrap();
        store
            .complete_node("identity:check", &output("check", 1))
            .unwrap();
        store.advance("identity:check", "route", json!({})).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(statement, [])
            .unwrap();
        assert!(
            matches!(recovery::scan(&store), Err(Error::Corrupt)),
            "{statement}"
        );
        assert!(
            matches!(store.completed_outputs("identity"), Err(Error::Corrupt)),
            "{statement}"
        );
    }
}

#[test]
fn short_credentials_do_not_redact_control_digests_or_break_recovery() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("schemas")).unwrap();
    let mut yaml: serde_yaml::Value =
        serde_yaml::from_str(include_str!("../examples/scenario-a/flow.yaml")).unwrap();
    yaml["flow"]["input_schema"]["properties"]["api_key"] =
        serde_yaml::from_str("type: string").unwrap();
    std::fs::write(
        dir.path().join("flow.yaml"),
        serde_yaml::to_string(&yaml).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("runtimes.yaml"),
        include_str!("../examples/scenario-a/runtimes.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("schemas/check.json"),
        include_str!("../examples/scenario-a/schemas/check.json"),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&dir.path().join("flow.yaml")).unwrap();
    let mut store = Store::open(&dir.path().join("state.db")).unwrap();
    store
        .create_flow(
            "short",
            &definition,
            &json!({"text":"synthetic","api_key":"a"}),
            dir.path(),
        )
        .unwrap();
    store.start_node("short:check", "sensitive task").unwrap();
    store
        .set_session("short:check", "sample-session", 1)
        .unwrap();
    assert!(
        !serde_json::to_string(&store.events(None).unwrap())
            .unwrap()
            .contains("sample-session")
    );
    store
        .complete_node("short:check", &output("check", 1))
        .unwrap();
    store.advance("short:check", "route", json!({})).unwrap();
    assert!(recovery::scan(&store).is_ok());
    assert_eq!(store.completed_outputs("short").unwrap().len(), 1);
    store
        .terminate("short", FlowStatus::Cancelled, "stop")
        .unwrap();
    store
        .record(NewEvent {
            event_id: "short:late".into(),
            flow_instance_id: "short".into(),
            node_instance_id: None,
            kind: "node_progress".into(),
            payload: json!({"text":"late message"}),
        })
        .unwrap();
    assert!(recovery::scan(&store).unwrap().is_empty());
}

#[test]
fn deleted_flow_and_orphaned_projection_never_look_like_an_empty_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "missingflow");
    store.start_node("missingflow:check", "snapshot").unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "PRAGMA foreign_keys=OFF; DELETE FROM flow_instances WHERE id='missingflow';",
        )
        .unwrap();
    assert!(matches!(store.verify_chain(), Err(Error::Corrupt)));
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    assert!(matches!(Store::open(&path), Err(Error::Corrupt)));
}

#[test]
fn waiting_flow_does_not_authorize_a_new_node_drive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "waiting");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE flow_instances SET status='waiting_human' WHERE id='waiting'",
            [],
        )
        .unwrap();
    assert!(matches!(
        store.start_node("waiting:check", "snapshot"),
        Err(Error::Transition)
    ));
    assert_eq!(store.events(None).unwrap().len(), 1);
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt))); // Waiting without HumanRequested is forged.
}

#[test]
fn distinct_case_sensitive_flow_ids_have_distinct_locks_on_all_platforms() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = create(&path, "caseflow");
    store
        .create_flow(
            "CASEFLOW",
            &definition(),
            &json!({"text":"other task"}),
            dir.path(),
        )
        .unwrap();
    let other = Store::open(&path).unwrap();
    let lower = store.lock_flow("caseflow").unwrap();
    let upper = other.lock_flow("CASEFLOW").unwrap();
    assert!(matches!(other.lock_flow("caseflow"), Err(Error::Busy)));
    assert!(matches!(store.lock_flow("CASEFLOW"), Err(Error::Busy)));
    drop(lower);
    drop(upper);
    assert!(other.lock_flow("caseflow").is_ok());
    assert!(store.lock_flow("CASEFLOW").is_ok());
    assert_eq!(recovery::scan(&store).unwrap().len(), 2);
}

#[test]
fn concurrent_chain_verification_uses_one_consistent_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let store = create(&path, "race");
    let writer_path = path.clone();
    let writer = std::thread::spawn(move || {
        let mut store = Store::open(&writer_path).unwrap();
        for index in 0..500 {
            store
                .record(NewEvent {
                    event_id: format!("race:progress:{index}"),
                    flow_instance_id: "race".into(),
                    node_instance_id: None,
                    kind: "node_progress".into(),
                    payload: json!({"index":index}),
                })
                .unwrap();
        }
    });
    for _ in 0..150 {
        store.verify_chain().unwrap();
        recovery::scan(&store).unwrap();
    }
    writer.join().unwrap();
    store.verify_chain().unwrap();
    assert_eq!(store.events(None).unwrap().len(), 501);
}

#[cfg(feature = "test-hooks")]
#[test]
fn crash_child() {
    let Ok(db) = std::env::var("ACPFLOW_TEST_CRASH_DB") else {
        return;
    };
    let marker = std::env::var("ACPFLOW_TEST_CRASH_MARKER").unwrap();
    let mut store = Store::open(Path::new(&db)).unwrap();
    store.before_projection(move |tx| {
        let count: i64 = tx
            .query_row(
                "SELECT count(*) FROM event_log WHERE kind='NodeStart'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let status: String = tx
            .query_row(
                "SELECT status FROM node_instances WHERE id='crash:check'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        std::fs::write(
            marker,
            json!({"event_count":count,"status":status}).to_string(),
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(30));
    });
    store.start_node("crash:check", "snapshot").unwrap();
}

#[cfg(feature = "test-hooks")]
#[test]
fn forced_process_death_after_event_before_projection_rolls_back_both() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let marker = dir.path().join("marker.json");
    let store = create(&path, "crash");
    drop(store);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--nocapture"])
        .env("ACPFLOW_TEST_CRASH_DB", &path)
        .env("ACPFLOW_TEST_CRASH_MARKER", &marker)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let visible = marker.exists();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(visible, "child did not reach failpoint");
    let observation: serde_json::Value =
        serde_json::from_slice(&std::fs::read(marker).unwrap()).unwrap();
    assert_eq!(observation, json!({"event_count":1,"status":"pending"}));
    let mut store = Store::open(&path).unwrap();
    assert_eq!(store.events(None).unwrap().len(), 1);
    assert_eq!(
        store.node("crash:check").unwrap().status,
        NodeStatus::Pending
    );
    assert!(store.start_node("crash:check", "snapshot").unwrap().drive);
}
