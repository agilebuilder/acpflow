#![cfg(feature = "integration")]
//! Independent bootstrap-control tests derived from the approved v1 contract.
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Integration},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use rusqlite::Connection;
use serde_json::json;
use std::{path::PathBuf, sync::Arc};

struct Lab {
    db: PathBuf,
    api: Integration,
    revision: String,
    _root: tempfile::TempDir,
}
fn lab(command: Option<&str>, prompt: &str) -> Lab {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("control.db");
    let workspace = root.path().join("work");
    std::fs::create_dir(&workspace).unwrap();
    let missing = root.path().join("independent-runtime-not-installed");
    let definition = json!({"acpflow_version":"1","flow":{"id":"independent-control","contract_version":"1","input_schema":{"type":"object","required":["value"],"properties":{"value":{"type":"integer"}},"additionalProperties":false}},"runtimes":{"peer":{"command":command.unwrap_or(missing.to_str().unwrap())}},"nodes":[{"id":"worker","type":"agent","runtime":"peer","input":{"template":prompt},"output_contract":{"structured":"none"}}],"edges":[{"id":"entry","from":"start","to":"worker"},{"id":"finish","from":"worker","to":"end"}]});
    let source = root.path().join("flow.json");
    std::fs::write(&source, serde_json::to_vec(&definition).unwrap()).unwrap();
    let loaded = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let revision = api
        .register_workflow("owned-control", &loaded, &workspace)
        .unwrap();
    Lab {
        _root: root,
        db,
        api,
        revision,
    }
}
fn caller(lab: &mut Lab) -> Caller {
    let (id, token) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&id, "owned-control", &lab.revision)
        .unwrap();
    lab.api.authenticate(&id, &token).unwrap()
}
fn start(lab: &Lab, key: &str) -> Request {
    Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"owned-control","revision":lab.revision,"input":{"value":4},"idempotencyKey":key})).unwrap()).unwrap()
}
fn cancel(operation: &str, epoch: u64) -> Request {
    Request::parse(
        &serde_json::to_vec(
            &json!({"v":1,"action":"cancel","operationId":operation,"controllerEpoch":epoch}),
        )
        .unwrap(),
    )
    .unwrap()
}
fn state(db: &std::path::Path) -> (Vec<String>, Vec<String>) {
    let connection = Connection::open(db).unwrap();
    let rows = |sql| {
        connection
            .prepare(sql)
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    (
        rows(
            "SELECT json_object('id',id,'status',status,'definition',definition_snapshot,'input',input,'current',current_node_ids,'lastSeq',last_event_seq,'lastHash',last_event_hash) FROM flow_instances ORDER BY id",
        ),
        rows(
            "SELECT json_object('seq',seq,'id',event_id,'kind',kind,'payload',payload,'hash',hash,'contentHash',content_hash) FROM event_log ORDER BY seq",
        ),
    )
}
fn phase(db: &std::path::Path, operation: &str) -> String {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT phase FROM integration_controllers WHERE operation_id=?1",
            [operation],
            |r| r.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn independent_cancel_before_drive_is_durable_and_does_not_spawn() {
    let mut lab = lab(None, "no-runtime-work");
    let owner = caller(&mut lab);
    let receipt = lab.api.start(&owner, &start(&lab, "before-drive")).unwrap();
    let mut driver = receipt.controller.unwrap();
    let control = driver.control();
    let command = cancel(&receipt.view.operation_id, driver.epoch());
    let cancelled = control.cancel(&owner, &command).unwrap();
    assert_eq!(cancelled.status, FlowStatus::Cancelled);
    let once = state(&lab.db);
    assert_eq!(
        control.cancel(&owner, &command).unwrap().status,
        FlowStatus::Cancelled
    );
    assert_eq!(state(&lab.db), once);
    let result = driver.drive(Arc::new(|_| Ok(())), None).await.unwrap();
    assert_eq!(result.status, FlowStatus::Cancelled);
    let events = Store::open_read_only(&lab.db)
        .unwrap()
        .events(Some(&receipt.view.flow_id))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        1
    );
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "process_spawned" | "NodeStart" | "FlowSucceeded"
    )));
    assert_eq!(phase(&lab.db, &receipt.view.operation_id), "detached");
    let completed = state(&lab.db);
    assert_eq!(
        control.cancel(&owner, &command).unwrap().status,
        FlowStatus::Cancelled
    );
    assert_eq!(state(&lab.db), completed);
}

#[test]
fn independent_wrong_caller_session_operation_and_epoch_do_not_mutate() {
    let mut lab = lab(None, "fixed");
    let (id, token) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&id, "owned-control", &lab.revision)
        .unwrap();
    let owner = lab.api.authenticate(&id, &token).unwrap();
    let other_session = lab.api.authenticate(&id, &token).unwrap();
    let other = caller(&mut lab);
    let receipt = lab.api.start(&owner, &start(&lab, "scope")).unwrap();
    let driver = receipt.controller.unwrap();
    let control = driver.control();
    let before = state(&lab.db);
    assert!(
        control
            .cancel(&other_session, &cancel(&receipt.view.operation_id, 1))
            .is_err()
    );
    assert!(
        control
            .cancel(&other, &cancel(&receipt.view.operation_id, 1))
            .is_err()
    );
    assert!(
        control
            .cancel(&owner, &cancel("op_00000000000000000000000000000000", 1))
            .is_err()
    );
    assert!(
        control
            .cancel(&owner, &cancel(&receipt.view.operation_id, 2))
            .is_err()
    );
    assert!(
        control
            .cancel(&owner, &start(&lab, "wrong-action"))
            .is_err()
    );
    assert_eq!(state(&lab.db), before);
    assert_eq!(
        control
            .cancel(&owner, &cancel(&receipt.view.operation_id, 1))
            .unwrap()
            .status,
        FlowStatus::Cancelled
    );
}

#[test]
fn independent_current_metadata_revocation_fences_an_existing_control() {
    for damage in ["principal", "session", "installation", "epoch", "phase"] {
        let mut lab = lab(None, "fixed");
        let owner = caller(&mut lab);
        let receipt = lab.api.start(&owner, &start(&lab, "late-control")).unwrap();
        let driver = receipt.controller.unwrap();
        let control = driver.control();
        let connection = Connection::open(&lab.db).unwrap();
        match damage {
            "principal" => {
                connection
                    .execute("UPDATE integration_principals SET enabled=0", [])
                    .unwrap();
            }
            "session" => {
                connection
                    .execute("UPDATE integration_sessions SET phase='revoked'", [])
                    .unwrap();
            }
            "installation" => {
                connection
                    .execute(
                        "UPDATE integration_installation SET installation_id=?1",
                        ["e".repeat(32)],
                    )
                    .unwrap();
            }
            "epoch" => {
                connection
                    .execute("UPDATE integration_controllers SET epoch=2", [])
                    .unwrap();
            }
            "phase" => {
                connection
                    .execute("UPDATE integration_controllers SET phase='quiescing'", [])
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let before = state(&lab.db);
        assert!(
            control
                .cancel(&owner, &cancel(&receipt.view.operation_id, 1))
                .is_err(),
            "late metadata unexpectedly accepted"
        );
        assert_eq!(state(&lab.db), before);
    }
}

#[tokio::test]
async fn independent_quarantine_is_not_user_cancel_or_detached_recovery() {
    let mut lab = lab(None, "fixed");
    let owner = caller(&mut lab);
    let invocation = start(&lab, "lost-connection");
    let receipt = lab.api.start(&owner, &invocation).unwrap();
    let mut driver = receipt.controller.unwrap();
    let control = driver.control();
    let mut old_store = driver.open_store().unwrap();
    assert!(control.stop_runtime_after_quarantine().await.is_err());
    control.quarantine().unwrap();
    let first = state(&lab.db);
    control.quarantine().unwrap();
    assert_eq!(state(&lab.db), first);
    assert_eq!(phase(&lab.db, &receipt.view.operation_id), "quiescing");
    assert_eq!(
        lab.api
            .inspect(&owner, &receipt.view.operation_id)
            .unwrap()
            .status,
        FlowStatus::Running
    );
    assert!(
        old_store
            .terminate(&receipt.view.flow_id, FlowStatus::Cancelled, "late")
            .is_err()
    );
    assert!(
        control
            .cancel(&owner, &cancel(&receipt.view.operation_id, 1))
            .is_err()
    );
    assert!(driver.open_store().is_err());
    assert!(driver.drive(Arc::new(|_| Ok(())), None).await.is_err());
    assert!(driver.drive(Arc::new(|_| Ok(())), None).await.is_err());
    control.stop_runtime_after_quarantine().await.unwrap();
    let repeated = lab.api.start(&owner, &invocation).unwrap();
    assert!(repeated.controller.is_none());
    let events = Store::open_read_only(&lab.db)
        .unwrap()
        .events(Some(&receipt.view.flow_id))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .count(),
        1
    );
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "CancelRequested" | "FlowSucceeded" | "IntegrationDriverDetached" | "process_spawned"
    )));
}

#[tokio::test]
async fn independent_completed_outcome_cannot_be_redriven_or_cancelled_backwards() {
    let mut lab = lab(None, "fixed");
    let owner = caller(&mut lab);
    let receipt = lab.api.start(&owner, &start(&lab, "one-shot")).unwrap();
    let mut driver = receipt.controller.unwrap();
    let control = driver.control();
    let result = driver.drive(Arc::new(|_| Ok(())), None).await.unwrap();
    assert_eq!(result.status, FlowStatus::Failed);
    let before = state(&lab.db);
    assert!(driver.drive(Arc::new(|_| Ok(())), None).await.is_err());
    assert_eq!(
        control
            .cancel(&owner, &cancel(&receipt.view.operation_id, 1))
            .unwrap()
            .status,
        FlowStatus::Failed
    );
    assert_eq!(state(&lab.db), before);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_running_prompt_cancel_targets_the_actual_engine() {
    let mut lab = lab(Some(env!("CARGO_BIN_EXE_acp-test-agent")), "wait");
    let owner = caller(&mut lab);
    let receipt = lab.api.start(&owner, &start(&lab, "running")).unwrap();
    let mut driver = receipt.controller.unwrap();
    let control = driver.control();
    let task = tokio::spawn(async move { driver.drive(Arc::new(|_| Ok(())), None).await });
    let marker = lab._root.path().join("work").join("order");
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if std::fs::read_to_string(&marker).is_ok_and(|text| text.contains("start:wait")) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Runtime never established the actual pending prompt");
    let receipt_cancel = control
        .cancel(&owner, &cancel(&receipt.view.operation_id, 1))
        .unwrap();
    assert_eq!(receipt_cancel.status, FlowStatus::Cancelled);
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::Cancelled);
    let events = Store::open_read_only(&lab.db)
        .unwrap()
        .events(Some(&receipt.view.flow_id))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        1
    );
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
    assert!(!events.iter().any(|e| e.kind == "FlowSucceeded"));
    assert_eq!(phase(&lab.db, &receipt.view.operation_id), "detached");
}
