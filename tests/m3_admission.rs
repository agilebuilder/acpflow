#![cfg(feature = "integration")]
use acpflow::{
    Error,
    definition::LoadedDefinition,
    integration::{
        facade::{Credential, Integration},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use rusqlite::Connection;
use serde_json::{Value, json};
fn definition(root: &std::path::Path) -> LoadedDefinition {
    let flow = json!({"acpflow_version":"1","flow":{"id":"read","contract_version":"1","input_schema":{"type":"object","required":["n"],"properties":{"n":{"type":"integer"}},"additionalProperties":false}},"runtimes":{"r":{"command":"unused"}},"nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":"Read {{flow.input.n}}"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"a"},{"id":"e","from":"a","to":"end"}]});
    std::fs::write(root.join("flow.yaml"), serde_json::to_vec(&flow).unwrap()).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}
fn request(revision: &str, key: &str, n: i64) -> Request {
    Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"read","revision":revision,"input":{"n":n},"idempotencyKey":key})).unwrap()).unwrap()
}
#[test]
fn atomic_admission_replay_and_scoped_authority() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let revision = api.register_workflow("read", &def, root.path()).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "read", &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    assert!(
        api.authenticate(&principal, &Credential::from_bytes([0; 32]))
            .is_err()
    );
    let created = api.start(&caller, &request(&revision, "one", 2)).unwrap();
    let replay = api.start(&caller, &request(&revision, "one", 2)).unwrap();
    assert_eq!(created.view.operation_id, replay.view.operation_id);
    assert!(replay.controller.is_none());
    assert!(matches!(
        api.start(&caller, &request(&revision, "one", 3)),
        Err(Error::Conflict)
    ));
    let controller = created.controller.unwrap();
    let mut store = controller.open_store().unwrap();
    store
        .start_node(&format!("{}:a", controller.flow_id()), "input")
        .unwrap();
    assert!(
        Store::open(&db)
            .unwrap()
            .terminate(controller.flow_id(), FlowStatus::Cancelled, "user")
            .is_err()
    );
    assert!(
        Store::open(&db)
            .unwrap()
            .lock_flow(controller.flow_id())
            .is_err()
    );
    store.verify_chain().unwrap();
    let count: i64 = Connection::open(&db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM event_log WHERE kind='IntegrationOperationBound'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    drop(controller);
    assert!(
        store
            .terminate(&created.view.flow_id, FlowStatus::Cancelled, "user")
            .is_err()
    );
}
#[test]
fn schema_validation_and_failed_projection_leave_no_operation() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api.register_workflow("read", &def, root.path()).unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "read", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let mut value: Value = serde_json::to_value(request(&rev, "invalid", 2)).unwrap();
    value["input"] = json!({"n":"bad"});
    assert!(
        api.start(
            &caller,
            &Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
        )
        .is_err()
    );
    let connection = Connection::open(&db).unwrap();
    connection.execute_batch("CREATE TRIGGER reject_flow BEFORE INSERT ON flow_instances BEGIN SELECT RAISE(ABORT,'fixture fault'); END;").unwrap();
    assert!(api.start(&caller, &request(&rev, "rolled", 2)).is_err());
    for table in [
        "integration_operations",
        "integration_controllers",
        "flow_instances",
        "event_log",
    ] {
        let count: i64 = connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
    connection
        .execute_batch("DROP TRIGGER reject_flow")
        .unwrap();
    api.start(&caller, &request(&rev, "rolled", 2)).unwrap();
}
#[test]
fn pre_upgrade_cached_connection_cannot_write_controlled_rows() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    drop(Store::open(&db).unwrap());
    let old = Connection::open(&db).unwrap();
    old.prepare_cached("UPDATE flow_instances SET status=?1 WHERE id=?2")
        .unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api.register_workflow("read", &def, root.path()).unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "read", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let receipt = api
        .start(&caller, &request(&rev, "native-cache", 3))
        .unwrap();
    let mut cached = old.prepare_cached("UPDATE flow_instances SET status=?1 WHERE id=?2");
    if let Ok(statement) = cached.as_mut() {
        assert!(
            statement
                .execute(["cancelled", receipt.view.flow_id.as_str()])
                .is_err()
        );
    }
    assert_eq!(
        api.inspect(&caller, &receipt.view.operation_id)
            .unwrap()
            .status,
        FlowStatus::Running
    );
}

#[tokio::test]
async fn completed_owned_engine_releases_capacity_without_active_detach() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api.register_workflow("read", &def, root.path()).unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "read", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let trace = Connection::open(&db).unwrap();
    trace.execute_batch("CREATE TABLE close_trace(old TEXT,new TEXT); CREATE TRIGGER observe_phase AFTER UPDATE OF phase ON integration_controllers BEGIN INSERT INTO close_trace VALUES(OLD.phase,NEW.phase); END;").unwrap();
    for n in 0..10 {
        let receipt = api
            .start(&caller, &request(&rev, &format!("finish-{n}"), n))
            .unwrap();
        let mut controller = receipt.controller.unwrap();
        // The intentionally absent operator-configured runtime actually fails to
        // spawn in Engine. A failed business result is still terminal, not success.
        let outcome = controller
            .drive(std::sync::Arc::new(|_| Ok(())), None)
            .await
            .unwrap();
        assert_eq!(outcome.status, FlowStatus::Failed);
        assert!(controller.open_store().is_err());
        let phase: String = Connection::open(&db)
            .unwrap()
            .query_row(
                "SELECT phase FROM integration_controllers WHERE operation_id=?1",
                [&receipt.view.operation_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(phase, "detached");
        let transitions: Vec<(String, String)> = trace
            .prepare("SELECT old,new FROM close_trace ORDER BY rowid DESC LIMIT 2")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            transitions,
            vec![
                ("quiescing".into(), "detached".into()),
                ("active".into(), "quiescing".into())
            ]
        );
    }
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn actual_agent_to_code_closes_process_and_returns_defined_output() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let value = root.path().join("value.txt");
    std::fs::write(&value, "7").unwrap();
    let definition = json!({"acpflow_version":"1","flow":{"id":"native-read-code","contract_version":"1","outputs":[{"name":"answer","from":"nodes.compute.output.structured.answer"}]},"runtimes":{"peer":{"command":env!("CARGO_BIN_EXE_acp-test-agent")}},"nodes":[{"id":"read","type":"agent","runtime":"peer","input":{"template":format!("read:{}",value.to_string_lossy())},"output_contract":{"structured":"none"}},{"id":"compute","type":"code","input":{"source":"nodes.read.output"},"code":"return {answer: Number(input.text)+1};","limits":{"timeout_ms":3000}}],"edges":[{"id":"s","from":"start","to":"read"},{"id":"next","from":"read","to":"compute"},{"id":"end","from":"compute","to":"end"}]});
    let file = root.path().join("native.yaml");
    std::fs::write(&file, serde_json::to_vec(&definition).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&file).unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api
        .register_workflow("read", &definition, root.path())
        .unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "read", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let receipt = api
        .start(&caller, &request(&rev, "actual-native", 0))
        .unwrap();
    let mut controller = receipt.controller.unwrap();
    let outcome = controller
        .drive(
            std::sync::Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    assert_eq!(outcome.output.unwrap().structured, json!({"answer":8}));
    let store = Store::open_read_only(&db).unwrap();
    let events = store.events(Some(&receipt.view.flow_id)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "process_spawned")
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter(|e| e.kind == "process_exit").count(),
        1
    );
    assert_eq!(events.last().unwrap().kind, "IntegrationDriverDetached");
    assert!(controller.open_store().is_err());
}

#[test]
fn independent_outbox_management_does_not_need_controller_authority() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let def = definition(root.path());
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api.register_workflow("read", &def, root.path()).unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "read", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let receipt = api
        .start(&caller, &request(&rev, "managed-outbox", 4))
        .unwrap();
    let mut outbox = Store::open(&db).unwrap();
    let raw = Connection::open(&db).unwrap();
    let id = outbox.events(Some(&receipt.view.flow_id)).unwrap()[0]
        .event_id
        .clone();
    for _ in 0..8 {
        raw.execute(
            "UPDATE outbox SET next_attempt_at=0 WHERE status='pending'",
            [],
        )
        .unwrap();
        let entry = outbox.outbox_claim("local", 1).unwrap().pop().unwrap();
        assert_eq!(entry.event.event_id, id);
        outbox.outbox_nack("local", &id, &entry.receipt).unwrap();
    }
    assert_eq!(outbox.outbox_dead("local").unwrap().len(), 1);
    outbox.outbox_retry("local", &id, 1).unwrap();
    let events = outbox.events(Some(&receipt.view.flow_id)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "OutboxDeadLettered")
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter(|e| e.kind == "OutboxRetried").count(),
        1
    );
    acpflow::recovery::scan(&outbox).unwrap();
    assert_eq!(
        api.inspect(&caller, &receipt.view.operation_id)
            .unwrap()
            .status,
        FlowStatus::Running
    );
}
