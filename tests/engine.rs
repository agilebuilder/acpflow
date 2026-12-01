#![cfg(feature = "test-hooks")]
#[path = "support/m1_fixture.rs"]
mod m1_fixture;
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::json;
use std::{path::Path, sync::Arc, time::Duration};

fn fixture(root: &Path, task: &str, fallback: bool) -> LoadedDefinition {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a");
    std::fs::create_dir_all(root.join("schemas")).unwrap();
    std::fs::copy(
        source.join("schemas/check.json"),
        root.join("schemas/check.json"),
    )
    .unwrap();
    let mut flow =
        acpflow::definition::parse(&std::fs::read_to_string(source.join("flow.yaml")).unwrap())
            .unwrap();
    for node in &mut flow.nodes {
        match node {
            acpflow::definition::Node::Agent(agent) if agent.id == "check" => {
                agent.input.template = task.into()
            }
            acpflow::definition::Node::Gate(gate) if !fallback => gate.fallback_edge = None,
            _ => {}
        }
    }
    std::fs::write(
        root.join("flow.yaml"),
        serde_yaml::to_string(&flow).unwrap(),
    )
    .unwrap();
    let runtime = json!({"command":env!("CARGO_BIN_EXE_acp-test-agent"),"args":[],"idle_ttl":"5m"});
    std::fs::write(
        root.join("runtimes.yaml"),
        json!({"runtimes":{"checker":runtime,"developer":runtime}}).to_string(),
    )
    .unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn make_engine(db: &Path) -> Engine {
    Engine::new(Store::open(db).unwrap(), Arc::new(|_| Ok(())))
}

#[tokio::test]
async fn scenario_a_routes_both_paths_and_extraction_failure_never_retries_agent() {
    for (task, expected_nodes) in [("TEST_READY", 3), ("TEST_REJECT", 2), ("malformed", 2)] {
        let dir = tempfile::tempdir().unwrap();
        let definition = fixture(dir.path(), task, true);
        let db = dir.path().join("state.db");
        let engine = make_engine(&db);
        engine
            .create(
                "flow",
                &definition,
                &json!({"text":"task"}),
                &dir.path().join("work"),
            )
            .unwrap();
        let outcome = engine.drive("flow").await.unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
        assert_eq!(
            outcome.output.unwrap().node_id,
            if expected_nodes == 3 { "dev" } else { "check" }
        );
        engine.shutdown().await;
        let store = Store::open(&db).unwrap();
        let nodes = store.nodes("flow").unwrap();
        for node in nodes.iter().filter(|n| n.node_id != "route") {
            assert_eq!(
                node.progress_snapshot.as_ref().unwrap().last_message,
                node.output_envelope.as_ref().unwrap().text
            );
        }
        assert_eq!(nodes.len(), expected_nodes);
        assert!(
            nodes
                .iter()
                .all(|n| n.status == NodeStatus::Succeeded && n.attempt == 1)
        );
        assert_eq!(
            store
                .events(Some("flow"))
                .unwrap()
                .iter()
                .filter(|e| e.kind == "NodeStart" && e.payload["_engine_audit_only"] != true)
                .count(),
            expected_nodes
        );
        acpflow::recovery::scan(&store).unwrap();
    }
}
#[tokio::test]
async fn no_fallback_fails_the_gate_without_reexecuting_the_completed_agent() {
    let dir = tempfile::tempdir().unwrap();
    let definition = fixture(dir.path(), "malformed", false);
    let db = dir.path().join("state.db");
    let engine = make_engine(&db);
    engine
        .create(
            "flow",
            &definition,
            &json!({"text":"task"}),
            &dir.path().join("work"),
        )
        .unwrap();
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Failed
    );
    engine.shutdown().await;
    let store = Store::open(&db).unwrap();
    assert_eq!(
        store.node("flow:check").unwrap().status,
        NodeStatus::Succeeded
    );
    assert_eq!(store.node("flow:route").unwrap().status, NodeStatus::Failed);
    assert_eq!(store.node("flow:check").unwrap().attempt, 1);
    assert!(
        store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeFailed" && e.payload["code"] == "missing_fallback")
    );
}
#[tokio::test]
async fn transient_retry_increments_attempt_and_preserves_frozen_input() {
    let dir = tempfile::tempdir().unwrap();
    let definition = fixture(dir.path(), "TEST_READY TEST_DIE_ONCE", true);
    let db = dir.path().join("state.db");
    let engine = make_engine(&db);
    engine
        .create(
            "flow",
            &definition,
            &json!({"text":"task"}),
            &dir.path().join("work"),
        )
        .unwrap();
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    engine.shutdown().await;
    let store = Store::open(&db).unwrap();
    let check = store.node("flow:check").unwrap();
    assert_eq!(check.attempt, 2);
    assert!(check.output_envelope.unwrap().reattempted);
    let events = store.events(Some("flow")).unwrap();
    let hashes: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "NodeStart" && e.node_instance_id.as_deref() == Some("flow:check"))
        .map(|e| e.payload["input_hash"].clone())
        .collect();
    assert_eq!(hashes.len(), 2);
    assert_eq!(hashes[0], hashes[1]);
    acpflow::recovery::scan(&store).unwrap();
}
#[tokio::test]
async fn cancellation_is_durable_and_reaches_the_active_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut definition = fixture(dir.path(), "wait", true);
    let agent = definition
        .definition
        .nodes
        .iter_mut()
        .find_map(|n| match n {
            acpflow::definition::Node::Agent(a) if a.id == "check" => Some(a),
            _ => None,
        })
        .unwrap();
    agent.output_contract.structured = acpflow::definition::Structured::None;
    agent.output_contract.schema_ref = None;
    // Reload through a file so the definition version is recomputed.
    std::fs::write(
        dir.path().join("flow.yaml"),
        serde_yaml::to_string(&definition.definition).unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&dir.path().join("flow.yaml")).unwrap();
    let db = dir.path().join("state.db");
    let engine = Arc::new(make_engine(&db));
    let work = dir.path().join("work");
    engine
        .create("flow", &definition, &json!({"text":"task"}), &work)
        .unwrap();
    let runner = engine.clone();
    let task = tokio::spawn(async move { runner.drive("flow").await });
    for _ in 0..300 {
        if std::fs::read_to_string(work.join("order"))
            .unwrap_or_default()
            .contains("start:wait")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        std::fs::read_to_string(work.join("order"))
            .unwrap()
            .contains("start:wait")
    );
    engine.cancel("flow").unwrap();
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Cancelled);
    engine.shutdown().await;
    let events = Store::open(&db).unwrap().events(Some("flow")).unwrap();
    let requested = events
        .iter()
        .position(|e| e.kind == "CancelRequested")
        .unwrap();
    let sent = events.iter().position(|e| e.kind == "cancel_sent").unwrap();
    assert!(requested < sent);
    assert!(
        std::fs::read_to_string(work.join("order"))
            .unwrap()
            .contains("cancel")
    );
}
#[tokio::test]
async fn redacted_audit_identity_cannot_hide_the_terminal_agent_output() {
    let dir = tempfile::tempdir().unwrap();
    let mut definition = fixture(dir.path(), "TEST_REJECT", true);
    definition.definition.flow.input_schema = None;
    std::fs::write(
        dir.path().join("flow.yaml"),
        serde_yaml::to_string(&definition.definition).unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&dir.path().join("flow.yaml")).unwrap();
    let db = dir.path().join("state.db");
    let engine = make_engine(&db);
    engine
        .create(
            "flow",
            &definition,
            &json!({"text":"task","api_key":"check"}),
            &dir.path().join("work"),
        )
        .unwrap();
    let outcome = engine.drive("flow").await.unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    assert_eq!(outcome.output.unwrap().node_id, "check");
    engine.shutdown().await;
    assert!(
        Store::open(&db)
            .unwrap()
            .events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeComplete"
                && e.node_instance_id.as_deref() == Some("flow:check")
                && e.payload["envelope"]["node_id"] == "[REDACTED]")
    );
}
#[tokio::test]
async fn recovery_resumes_or_rebuilds_with_frozen_input_without_another_start() {
    use acpflow::{event::NewEvent, progress::ProgressSnapshot, template::Context};
    for unavailable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let definition = fixture(dir.path(), "TEST_READY", true);
        let db = dir.path().join("state.db");
        let engine = make_engine(&db);
        let work = dir.path().join("work");
        let input = json!({"text":"task"});
        engine.create("flow", &definition, &input, &work).unwrap();
        let agent = definition
            .definition
            .nodes
            .iter()
            .find_map(|n| match n {
                acpflow::definition::Node::Agent(a) if a.id == "check" => Some(a),
                _ => None,
            })
            .unwrap();
        let frozen = definition
            .prepare_input(
                agent,
                &Context {
                    flow_input: &input,
                    completed: &Default::default(),
                },
            )
            .unwrap();
        let mut store = Store::open(&db).unwrap();
        store.start_node("flow:check", &frozen).unwrap();
        store
            .set_session("flow:check", "previous-session", 1)
            .unwrap();
        if !unavailable {
            std::fs::write(work.join("previous-session"), b"saved").unwrap();
        }
        store
            .record_progress(
                NewEvent {
                    event_id: "progress-before-crash".into(),
                    flow_instance_id: "flow".into(),
                    node_instance_id: Some("flow:check".into()),
                    kind: "node_progress".into(),
                    payload: json!({"update":{}}),
                },
                &ProgressSnapshot {
                    last_message: "synthetic prior progress".into(),
                    files: vec!["existing.txt".into()],
                },
            )
            .unwrap();
        drop(store);
        assert_eq!(
            engine.drive("flow").await.unwrap().status,
            FlowStatus::Succeeded
        );
        engine.shutdown().await;
        let store = Store::open(&db).unwrap();
        let node = store.node("flow:check").unwrap();
        assert_eq!(node.attempt, 1);
        assert_eq!(node.input_snapshot.as_deref(), Some(frozen.as_str()));
        assert!(!node.output_envelope.unwrap().reattempted);
        let events = store.events(Some("flow")).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind == "NodeStart"
                    && e.node_instance_id.as_deref() == Some("flow:check"))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind == "recovery_summary")
                .count(),
            usize::from(unavailable)
        );
        assert_eq!(
            std::fs::read_to_string(work.join("order"))
                .unwrap()
                .contains("acpflow-recovery-summary:v1"),
            unavailable
        );
        acpflow::recovery::scan(&store).unwrap();
    }
}
#[tokio::test]
async fn completed_gate_projection_repairs_without_reexecuting_upstream() {
    use acpflow::{
        envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
        event,
    };
    let dir = tempfile::tempdir().unwrap();
    let definition = fixture(dir.path(), "TEST_READY", true);
    let db = dir.path().join("state.db");
    let engine = make_engine(&db);
    engine
        .create(
            "flow",
            &definition,
            &json!({"text":"task"}),
            &dir.path().join("work"),
        )
        .unwrap();
    let mut store = Store::open(&db).unwrap();
    store.start_node("flow:check", "frozen").unwrap();
    let meta = |id: &str| EnvelopeMeta {
        node_id: id.into(),
        attempt: 1,
        events_ref: "test".into(),
        started_at: event::timestamp(),
        finished_at: event::timestamp(),
    };
    let check = Envelope::normalize(
        meta("check"),
        "```json\n{\"verdict\":\"ready\",\"conditions_met\":true,\"reasons\":[]}\n```".into(),
        StopReason::EndTurn,
        Usage::default(),
        definition.schemas.get("check"),
    )
    .unwrap();
    store.complete_node("flow:check", &check).unwrap();
    store
        .advance("flow:check", "route", json!({"sequential":true}))
        .unwrap();
    store.start_node("flow:route", "gate input").unwrap();
    let gate = definition
        .definition
        .nodes
        .iter()
        .find_map(|n| match n {
            acpflow::definition::Node::Gate(g) => Some(g),
            _ => None,
        })
        .unwrap();
    let decision = definition
        .route(gate, &store.completed_outputs("flow").unwrap())
        .unwrap();
    let mut envelope = Envelope::normalize(
        meta("route"),
        String::new(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap();
    envelope.structured = serde_json::to_value(decision).unwrap();
    store.complete_node("flow:route", &envelope).unwrap();
    drop(store);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE node_instances SET status='running' WHERE id='flow:route'",
            [],
        )
        .unwrap();
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    engine.shutdown().await;
    let events = Store::open(&db).unwrap().events(Some("flow")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "process_spawned")
            .count(),
        1
    );
    assert_eq!(events.iter().filter(|e|e.kind=="NodeStart"&&e.node_instance_id.as_deref()==Some("flow:check")).count(),1);
    assert_eq!(
        events
            .iter()
            .filter(
                |e| e.kind == "NodeComplete" && e.node_instance_id.as_deref() == Some("flow:route")
            )
            .count(),
        1
    );
}
#[tokio::test]
async fn v1_projection_migrates_and_progress_corruption_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let definition = fixture(dir.path(), "TEST_REJECT", true);
    let db = dir.path().join("state.db");
    let original = m1_fixture::seed(
        &db,
        1,
        &definition,
        &json!({"text":"task"}),
        &dir.path().join("work"),
        None,
    );
    let original_snapshot: String = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id='flow'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let engine = make_engine(&db);
    let migrated = Store::open(&db).unwrap();
    assert_eq!(
        migrated.events(Some("flow")).unwrap()[0].hash,
        original[0].hash
    );
    assert!(
        migrated
            .flow("flow")
            .unwrap()
            .definition
            .engine_semantics
            .is_none()
    );
    let migrated_snapshot: String = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id='flow'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(migrated_snapshot, original_snapshot);
    drop(migrated);
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    engine.shutdown().await;
    drop(engine);
    for node in Store::open(&db).unwrap().nodes("flow").unwrap() {
        if let Some(raw) = node.raw_output_envelope() {
            assert!(
                serde_json::from_str::<serde_json::Value>(raw)
                    .unwrap()
                    .get("error_class")
                    .is_none()
            );
        }
    }
    let count = Store::open(&db)
        .unwrap()
        .events(Some("flow"))
        .unwrap()
        .len();
    let sql = rusqlite::Connection::open(&db).unwrap();
    sql.execute(
        "UPDATE node_instances SET progress_snapshot=?1 WHERE id='flow:check'",
        [json!({"last_message":"forged","files":[]}).to_string()],
    )
    .unwrap();
    drop(sql);
    let engine = make_engine(&db);
    assert!(matches!(
        engine.drive("flow").await,
        Err(acpflow::Error::Corrupt)
    ));
    engine.shutdown().await;
    assert_eq!(
        Store::open(&db)
            .unwrap()
            .events(Some("flow"))
            .unwrap()
            .len(),
        count
    );
}
#[tokio::test]
async fn missing_template_input_terminates_without_sending_a_prompt() {
    for legacy in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let definition = fixture(dir.path(), "{{flow.input.absent}}", true);
        let db = dir.path().join("state.db");
        if legacy {
            m1_fixture::seed(
                &db,
                1,
                &definition,
                &json!({"text":"task"}),
                &dir.path().join("work"),
                None,
            );
        }
        let engine = make_engine(&db);
        if !legacy {
            engine
                .create(
                    "flow",
                    &definition,
                    &json!({"text":"task"}),
                    &dir.path().join("work"),
                )
                .unwrap();
        }
        assert_eq!(
            engine.drive("flow").await.unwrap().status,
            FlowStatus::Failed
        );
        engine.shutdown().await;
        let store = Store::open(&db).unwrap();
        let events = store.events(Some("flow")).unwrap();
        assert!(!events.iter().any(|e| e.kind == "process_spawned"));
        if legacy {
            assert!(
                events
                    .iter()
                    .any(|e| e.kind == "FlowFailed" && e.payload["reason"] == "input_resolution")
            );
            assert!(!events.iter().any(|e| e.kind == "NodeFailed"));
        } else {
            assert!(
                events
                    .iter()
                    .any(|e| e.kind == "NodeStart" && e.payload["preparation_failed"] == true)
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "NodeFailed" && e.payload["code"] == "input_resolution")
                    .count(),
                1
            );
            assert!(
                events
                    .iter()
                    .any(|e| e.kind == "FlowFailed"
                        && e.payload["reason"] == "node_failure_exhausted")
            );
            let node = store.node("flow:check").unwrap();
            assert_eq!(node.status, NodeStatus::Failed);
            assert_eq!(
                node.error_class,
                Some(acpflow::state::ErrorClass::Permanent)
            );
            assert!(store.failure_resolution("flow:check").unwrap().is_none());
        }
        acpflow::recovery::scan(&store).unwrap();
    }
}
#[tokio::test]
async fn raw_side_effect_checkpoint_survives_death_before_derived_progress() {
    use acpflow::definition::{Edge, Node, Structured};
    let dir = tempfile::tempdir().unwrap();
    let mut definition = fixture(dir.path(), "TEST_EFFECT", true);
    definition.definition.nodes.retain(|n| n.id() == "check");
    let Node::Agent(agent) = &mut definition.definition.nodes[0] else {
        unreachable!()
    };
    agent.output_contract.structured = Structured::None;
    agent.output_contract.schema_ref = None;
    definition.definition.edges = vec![
        Edge {
            id: "begin".into(),
            from: "start".into(),
            to: "check".into(),
            when: None,
        },
        Edge {
            id: "done".into(),
            from: "check".into(),
            to: "end".into(),
            when: None,
        },
    ];
    std::fs::write(
        dir.path().join("flow.yaml"),
        serde_yaml::to_string(&definition.definition).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("input.json"),
        json!({"text":"task"}).to_string(),
    )
    .unwrap();
    let db = dir.path().join("state.db");
    let work = dir.path().join("work");
    let marker = dir.path().join("paused");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_acpflow"))
        .arg("run")
        .arg(dir.path().join("flow.yaml"))
        .arg("--input")
        .arg(dir.path().join("input.json"))
        .arg("--db")
        .arg(&db)
        .args(["--id", "flow", "--workspace"])
        .arg(&work)
        .env("ACPFLOW_TEST_PAUSE", "agent-update:check")
        .env("ACPFLOW_TEST_MARKER", &marker)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..1000 {
        if marker.exists() {
            break;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "engine exited before raw-update boundary"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !marker.exists() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("engine failed to pause at raw-update boundary");
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let store = Store::open(&db).unwrap();
    let node = store.node("flow:check").unwrap();
    assert_eq!(
        node.progress_snapshot.as_ref().unwrap().files,
        ["effect.txt"]
    );
    assert!(
        !store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "node_progress")
    );
    assert_eq!(
        std::fs::read_to_string(work.join("effect.txt")).unwrap(),
        "1"
    );
    std::fs::remove_file(work.join(node.resume_token.unwrap())).unwrap();
    drop(store);
    let engine = make_engine(&db);
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    engine.shutdown().await;
    assert!(work.join("summary-observed").is_file());
    assert_eq!(
        std::fs::read_to_string(work.join("effect.txt")).unwrap(),
        "1"
    );
    let store = Store::open(&db).unwrap();
    assert_eq!(store.node("flow:check").unwrap().attempt, 1);
    assert_eq!(
        store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "NodeStart")
            .count(),
        1
    );
    assert!(
        store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "recovery_summary")
    );
    acpflow::recovery::scan(&store).unwrap();
}
#[test]
fn concurrent_store_open_serializes_wal_bootstrap_and_migration() {
    let dir = tempfile::tempdir().unwrap();
    for iteration in 0..32 {
        let path = dir.path().join(format!("fresh-{iteration}.db"));
        let spawn = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "concurrent_store_open_actor",
                    "--nocapture",
                ])
                .env("ACPFLOW_TEST_OPEN_DB", &path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let first = spawn();
        let second = spawn();
        let a = first.wait_with_output().unwrap();
        let b = second.wait_with_output().unwrap();
        assert!(
            a.status.success()
                && b.status.success()
                && String::from_utf8_lossy(&a.stdout).contains("concurrent-open-complete")
                && String::from_utf8_lossy(&b.stdout).contains("concurrent-open-complete"),
            "fresh database {iteration}: a={:?} b={:?}",
            a.status,
            b.status
        );
        let store = Store::open(&path).unwrap();
        assert!(store.flows().unwrap().is_empty());
        store.verify_chain().unwrap();
        let sql = rusqlite::Connection::open(path).unwrap();
        assert_eq!(
            sql.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            9
        );
    }
}

#[test]
#[ignore = "subprocess actor explicitly invoked by concurrent Store initialization test"]
fn concurrent_store_open_actor() {
    let path = std::env::var_os("ACPFLOW_TEST_OPEN_DB").unwrap();
    let store = Store::open(Path::new(&path)).unwrap();
    assert!(store.flows().unwrap().is_empty());
    store.verify_chain().unwrap();
    println!("concurrent-open-complete");
}

#[test]
fn read_only_cli_observers_do_not_initialize_a_missing_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.db");
    for command in ["status", "events"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_acpflow"))
            .args([command, "--db"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
