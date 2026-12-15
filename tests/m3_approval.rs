#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Credential, Integration, StartReceipt},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
struct Lab {
    _root: tempfile::TempDir,
    db: PathBuf,
    api: Integration,
    caller: Caller,
    principal: String,
    credential: Credential,
    revision: String,
}
fn lab() -> Lab {
    lab_with_agent(false)
}
fn lab_with_agent(agent: bool) -> Lab {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let mut document = json!({"acpflow_version":"1","flow":{"id":"approval-boundary","contract_version":"1","outputs":[{"name":"decision","from":"nodes.review.output.structured.decision"}]},"runtimes":{},"nodes":[{"id":"prepare","type":"code","input":{"source":"flow.input"},"code":"return input;","limits":{"timeout_ms":5000}},{"id":"review","type":"approval","title":"Untrusted display text","input":{"template":"Review {{nodes.prepare.output.structured.value}}"},"approve_edge":"yes","reject_edge":"no"},{"id":"yes","type":"code","input":{"source":"flow.input"},"code":"return {branch: 'yes'};","limits":{"timeout_ms":5000}},{"id":"no","type":"code","input":{"source":"flow.input"},"code":"return {branch: 'no'};","limits":{"timeout_ms":5000}}],"edges":[{"id":"s","from":"start","to":"prepare"},{"id":"r","from":"prepare","to":"review"},{"id":"yes","from":"review","to":"yes"},{"id":"no","from":"review","to":"no"},{"id":"ey","from":"yes","to":"end"},{"id":"en","from":"no","to":"end"}]});
    if agent {
        document["runtimes"] = json!({"peer":{"command":env!("CARGO_BIN_EXE_acp-test-agent")}});
        document["nodes"].as_array_mut().unwrap().push(json!({"id":"agent","type":"agent","runtime":"peer","input":{"template":"hello"},"output_contract":{"structured":"none"}}));
        document["edges"][0]["to"] = json!("agent");
        document["edges"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"a","from":"agent","to":"prepare"}));
    }
    let path = root.path().join("workflow.json");
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    assert!(
        api.register_workflow("review", &definition, root.path())
            .is_err()
    );
    let revision = api
        .register_approval_workflow("review", &definition, root.path())
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "review", &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    Lab {
        _root: root,
        db,
        api,
        caller,
        principal,
        credential,
        revision,
    }
}
fn parse(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
async fn waiting(lab: &mut Lab, key: &str) -> StartReceipt {
    let mut receipt=lab.api.start(&lab.caller,&parse(json!({"v":1,"action":"start","workflow":"review","revision":lab.revision,"input":{"value":"<b>business</b>"},"idempotencyKey":key}))).unwrap();
    let outcome = receipt
        .controller
        .as_mut()
        .unwrap()
        .drive(
            Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, FlowStatus::WaitingHuman);
    assert!(outcome.output.is_none());
    receipt
}
fn decision(
    operation: &str,
    epoch: u64,
    id: &str,
    generation: u32,
    choice: &str,
    comment: &str,
) -> Request {
    parse(
        json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":epoch,"requestId":id,"generation":generation,"decision":choice,"comment":comment}),
    )
}
fn event_count(lab: &Lab, kind: &str) -> usize {
    Store::open_read_only(&lab.db)
        .unwrap()
        .events(None)
        .unwrap()
        .iter()
        .filter(|e| e.kind == kind)
        .count()
}

#[tokio::test]
async fn live_approval_requires_explicit_continue_and_terminal_replay_is_read_only() {
    for choice in ["approve", "reject"] {
        let mut lab = lab_with_agent(true);
        let mut receipt = lab.api.start(&lab.caller, &parse(json!({"v":1,"action":"start","workflow":"review","revision":lab.revision,"input":{"value":"live"},"idempotencyKey":"live"}))).unwrap();
        let mut live = receipt
            .controller
            .take()
            .unwrap()
            .into_live(
                &lab.caller,
                Arc::new(|_| Ok(())),
                Some(std::path::Path::new(env!(
                    "CARGO_BIN_EXE_acpflow-code-worker"
                ))),
            )
            .unwrap();
        let control = live.control();
        assert_eq!(
            live.drive_initial().await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        assert_eq!(event_count(&lab, "process_spawned"), 1);
        assert_eq!(event_count(&lab, "process_exit"), 0);
        let command = parse(
            json!({"v":1,"action":"continue","operationId":receipt.view.operation_id,"controllerEpoch":1}),
        );
        assert!(matches!(
            live.continue_operation(&lab.caller, &command).await,
            Err(acpflow::Error::AwaitingHuman)
        ));
        let pending = lab
            .api
            .approvals(&lab.caller, &receipt.view.operation_id)
            .unwrap();
        let p = &pending[0];
        let decide = decision(
            &receipt.view.operation_id,
            1,
            &p.request_id,
            p.generation,
            choice,
            "",
        );
        assert!(
            control
                .decide(&lab.caller, &decide)
                .unwrap()
                .continuation_required
        );
        assert_eq!(event_count(&lab, "NodeComplete"), 2);
        let foreign = lab
            .api
            .authenticate(&lab.principal, &lab.credential)
            .unwrap();
        assert!(matches!(
            live.continue_operation(&foreign, &command).await,
            Err(acpflow::Error::PermissionDenied)
        ));
        let stale = parse(
            json!({"v":1,"action":"continue","operationId":receipt.view.operation_id,"controllerEpoch":2}),
        );
        assert!(matches!(
            live.continue_operation(&lab.caller, &stale).await,
            Err(acpflow::Error::Conflict)
        ));
        let outcome = live
            .continue_operation(&lab.caller, &command)
            .await
            .unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
        let count = Store::open_read_only(&lab.db)
            .unwrap()
            .events(None)
            .unwrap()
            .len();
        let replay = live
            .continue_operation(&lab.caller, &command)
            .await
            .unwrap();
        assert_eq!(replay.status, FlowStatus::Succeeded);
        assert_eq!(
            Store::open_read_only(&lab.db)
                .unwrap()
                .events(None)
                .unwrap()
                .len(),
            count
        );
        assert_eq!(event_count(&lab, "HumanInput"), 1);
        assert_eq!(event_count(&lab, "IntegrationDriverDetached"), 1);
        assert_eq!(event_count(&lab, "process_spawned"), 1);
        assert_eq!(event_count(&lab, "process_exit"), 1);
    }
}

#[tokio::test]
async fn live_wait_cancel_has_explicit_owner_cleanup() {
    let mut lab = lab();
    let mut receipt = lab.api.start(&lab.caller, &parse(json!({"v":1,"action":"start","workflow":"review","revision":lab.revision,"input":{"value":"cancel"},"idempotencyKey":"cancel-live"}))).unwrap();
    let mut live = receipt
        .controller
        .take()
        .unwrap()
        .into_live(
            &lab.caller,
            Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .unwrap();
    assert_eq!(
        live.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    live.control().cancel(&lab.caller, &parse(json!({"v":1,"action":"cancel","operationId":receipt.view.operation_id,"controllerEpoch":1}))).unwrap();
    assert_eq!(
        live.finish_cancelled().await.unwrap().status,
        FlowStatus::Cancelled
    );
    assert_eq!(event_count(&lab, "HumanInput"), 0);
    assert_eq!(event_count(&lab, "IntegrationDriverDetached"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_before_the_drive_yields_cannot_implicitly_continue() {
    let mut lab = lab();
    let receipt=lab.api.start(&lab.caller,&parse(json!({"v":1,"action":"start","workflow":"review","revision":lab.revision,"input":{"value":"early"},"idempotencyKey":"early"}))).unwrap();
    let mut controller = receipt.controller.unwrap();
    let control = controller.control();
    let (ready, wait) = tokio::sync::oneshot::channel();
    let ready = std::sync::Mutex::new(Some(ready));
    let release = Arc::new(std::sync::Barrier::new(2));
    let barrier = release.clone();
    let observer = Arc::new(move |event: &acpflow::event::Event| {
        if event.kind == "HumanRequested" {
            ready.lock().unwrap().take().unwrap().send(()).unwrap();
            barrier.wait();
        }
        Ok(())
    });
    let driver = tokio::spawn(async move {
        let outcome = controller
            .drive(
                observer,
                Some(std::path::Path::new(env!(
                    "CARGO_BIN_EXE_acpflow-code-worker"
                ))),
            )
            .await
            .unwrap();
        assert_eq!(outcome.status, FlowStatus::WaitingHuman);
        controller
    });
    wait.await.unwrap();
    let pending = lab
        .api
        .approvals(&lab.caller, &receipt.view.operation_id)
        .unwrap();
    let p = &pending[0];
    let command = decision(
        &receipt.view.operation_id,
        1,
        &p.request_id,
        p.generation,
        "approve",
        "",
    );
    let early = control.decide(&lab.caller, &command);
    release.wait();
    let _controller = driver.await.unwrap();
    assert!(matches!(early, Err(acpflow::Error::Busy)));
    assert_eq!(event_count(&lab, "HumanInput"), 0);
    assert_eq!(event_count(&lab, "NodeComplete"), 1);
    assert!(
        control
            .decide(&lab.caller, &command)
            .unwrap()
            .continuation_required
    );
    assert_eq!(event_count(&lab, "NodeComplete"), 1);
}

#[tokio::test]
async fn actual_waiting_engine_decides_once_without_executing_continuation() {
    for choice in ["approve", "reject"] {
        let mut lab = lab();
        let receipt = waiting(&mut lab, "one").await;
        let controller = receipt.controller.unwrap();
        let control = controller.control();
        let pending = lab
            .api
            .approvals(&lab.caller, &receipt.view.operation_id)
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].content_notice, "untrusted_business_content");
        assert_eq!(pending[0].authorization_scope["kind"], "workflow_approval");
        let raw = serde_json::to_string(&pending).unwrap();
        assert!(!raw.contains("request_hash"));
        assert!(!raw.contains("runtime_fingerprint"));
        let command = decision(
            &receipt.view.operation_id,
            1,
            &pending[0].request_id,
            pending[0].generation,
            choice,
            "private-comment-marker",
        );
        let result = control.decide(&lab.caller, &command).unwrap();
        assert!(result.continuation_required);
        assert_eq!(result.operation.status, FlowStatus::Running);
        let duplicate = control.decide(&lab.caller, &command).unwrap();
        assert_eq!(duplicate.receipt, result.receipt);
        assert_eq!(event_count(&lab, "HumanInput"), 1);
        assert_eq!(event_count(&lab, "NodeComplete"), 1);
        assert!(
            lab.api
                .approvals(&lab.caller, &receipt.view.operation_id)
                .unwrap()
                .is_empty()
        );
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private-comment-marker")
        );
        assert!(
            control
                .decide(
                    &lab.caller,
                    &decision(
                        &receipt.view.operation_id,
                        1,
                        &pending[0].request_id,
                        pending[0].generation,
                        choice,
                        "changed-comment"
                    )
                )
                .is_err()
        );
        let other = if choice == "approve" {
            "reject"
        } else {
            "approve"
        };
        assert!(
            control
                .decide(
                    &lab.caller,
                    &decision(
                        &receipt.view.operation_id,
                        1,
                        &pending[0].request_id,
                        pending[0].generation,
                        other,
                        "private-comment-marker"
                    )
                )
                .is_err()
        );
        assert_eq!(event_count(&lab, "HumanInput"), 1);
    }
}

#[tokio::test]
async fn wrong_session_principal_epoch_generation_and_operation_have_no_mutation() {
    let mut lab = lab();
    let first = waiting(&mut lab, "first").await;
    let second = waiting(&mut lab, "second").await;
    let controller = first.controller.unwrap();
    let control = controller.control();
    let pending = lab
        .api
        .approvals(&lab.caller, &first.view.operation_id)
        .unwrap();
    let request = &pending[0];
    let command = decision(
        &first.view.operation_id,
        1,
        &request.request_id,
        request.generation,
        "approve",
        "",
    );
    let observer = lab
        .api
        .authenticate(&lab.principal, &lab.credential)
        .unwrap();
    assert_eq!(
        lab.api
            .approvals(&observer, &first.view.operation_id)
            .unwrap()
            .len(),
        1
    );
    assert!(control.decide(&observer, &command).is_err());
    let (other, credential) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&other, "review", &lab.revision)
        .unwrap();
    let foreign = lab.api.authenticate(&other, &credential).unwrap();
    assert!(
        lab.api
            .approvals(&foreign, &first.view.operation_id)
            .is_err()
    );
    assert!(control.decide(&foreign, &command).is_err());
    assert!(
        control
            .decide(
                &lab.caller,
                &decision(
                    &first.view.operation_id,
                    2,
                    &request.request_id,
                    request.generation,
                    "approve",
                    ""
                )
            )
            .is_err()
    );
    assert!(
        control
            .decide(
                &lab.caller,
                &decision(
                    &first.view.operation_id,
                    1,
                    &request.request_id,
                    request.generation + 1,
                    "approve",
                    ""
                )
            )
            .is_err()
    );
    let different = lab
        .api
        .approvals(&lab.caller, &second.view.operation_id)
        .unwrap();
    assert!(
        control
            .decide(
                &lab.caller,
                &decision(
                    &first.view.operation_id,
                    1,
                    &different[0].request_id,
                    different[0].generation,
                    "approve",
                    ""
                )
            )
            .is_err()
    );
    assert_eq!(event_count(&lab, "HumanInput"), 0);
    control.quarantine().unwrap();
    assert!(control.decide(&lab.caller, &command).is_err());
    assert_eq!(event_count(&lab, "HumanInput"), 0);
}

#[tokio::test]
async fn both_cancel_orders_preserve_the_original_decision_facts() {
    for decide_first in [false, true] {
        let mut lab = lab();
        let receipt = waiting(&mut lab, "race").await;
        let controller = receipt.controller.unwrap();
        let control = controller.control();
        let pending = lab
            .api
            .approvals(&lab.caller, &receipt.view.operation_id)
            .unwrap();
        let p = &pending[0];
        let command = decision(
            &receipt.view.operation_id,
            1,
            &p.request_id,
            p.generation,
            "approve",
            "",
        );
        let original = decide_first.then(|| control.decide(&lab.caller, &command).unwrap().receipt);
        control.cancel(&lab.caller,&parse(json!({"v":1,"action":"cancel","operationId":receipt.view.operation_id,"controllerEpoch":1}))).unwrap();
        if let Some(original) = original {
            let repeated = control.decide(&lab.caller, &command).unwrap();
            assert_eq!(repeated.receipt, original);
            assert!(!repeated.continuation_required);
            assert_eq!(repeated.operation.status, FlowStatus::Cancelled);
        } else {
            assert!(control.decide(&lab.caller, &command).is_err());
        }
        assert_eq!(event_count(&lab, "HumanInput"), usize::from(decide_first));
        assert_eq!(event_count(&lab, "CancelRequested"), 1);
    }
}

#[tokio::test]
async fn authorization_is_rechecked_after_append_inside_the_write_transaction() {
    for revoke in [
        "UPDATE integration_principals SET enabled=0;",
        "UPDATE integration_controllers SET epoch=epoch+1;",
    ] {
        let mut lab = lab();
        let receipt = waiting(&mut lab, "atomic").await;
        let controller = receipt.controller.unwrap();
        let control = controller.control();
        let pending = lab
            .api
            .approvals(&lab.caller, &receipt.view.operation_id)
            .unwrap();
        let p = &pending[0];
        let connection = rusqlite::Connection::open(&lab.db).unwrap();
        connection.execute_batch(&format!("CREATE TRIGGER test_revoke_after_append AFTER INSERT ON event_log WHEN NEW.kind='HumanInput' BEGIN {revoke} END;")).unwrap();
        let command = decision(
            &receipt.view.operation_id,
            1,
            &p.request_id,
            p.generation,
            "approve",
            "",
        );
        assert!(control.decide(&lab.caller, &command).is_err());
        assert_eq!(event_count(&lab, "HumanInput"), 0);
        assert_eq!(
            lab.api
                .approvals(&lab.caller, &receipt.view.operation_id)
                .unwrap()
                .len(),
            1
        );
        connection
            .execute_batch("DROP TRIGGER test_revoke_after_append;")
            .unwrap();
        assert!(control.decide(&lab.caller, &command).is_ok());
        assert_eq!(event_count(&lab, "HumanInput"), 1);
    }
}
