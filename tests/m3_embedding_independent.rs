#![cfg(feature = "integration")]
//! Independent local Rust consumer: no demo implementation or fixture is reused.
use acpflow::{
    Error,
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Integration},
        request::{Command, Decision, Request},
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

struct Consumer {
    directory: PathBuf,
    api: Integration,
    caller: Caller,
    revision: String,
}

impl Consumer {
    fn new() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("acpflow-rust-consumer-independent-")
            .tempdir()
            .unwrap()
            .keep();
        let file = directory.join("consumer.yaml");
        // Different data contract and independently authored workflow from the demo.
        std::fs::write(
            &file,
            r#"acpflow_version: '1'
flow:
  id: independent-consumer
  contract_version: '1'
  input_schema: {type: object, additionalProperties: false}
  outputs:
    - {name: disposition, from: nodes.publish.output.structured.disposition}
    - {name: checksum, from: nodes.publish.output.structured.checksum}
runtimes: {}
nodes:
  - id: consent
    type: approval
    title: Independent publishing review
    input: {template: Select the permitted publication branch.}
    approve_edge: release
    reject_edge: retain
  - id: publish
    type: code
    input: {source: nodes.consent.output}
    code: 'return {disposition: input.structured.approved ? "release" : "retain", checksum: [2, 3, 5].reduce((a, b) => a * b, 1)};'
    limits: {timeout_ms: 5000}
edges:
  - {id: enter, from: start, to: consent}
  - {id: release, from: consent, to: publish}
  - {id: retain, from: consent, to: publish}
  - {id: leave, from: publish, to: end}
"#,
        )
        .unwrap();
        let definition = LoadedDefinition::load(&file).unwrap();
        let mut api =
            Integration::setup(Store::open(&directory.join("consumer.db")).unwrap()).unwrap();
        let revision = api
            .register_approval_workflow("independent-consumer", &definition, &directory)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "independent-consumer", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        println!(
            "Preserved independent consumer fixture: {}",
            directory.display()
        );
        Self {
            directory,
            api,
            caller,
            revision,
        }
    }

    fn start_request(&self) -> Request {
        Request::parse(
            serde_json::to_vec(&json!({
                "v":1, "action":"start", "workflow":"independent-consumer",
                "revision":self.revision, "input":{}, "idempotencyKey":"consumer-once"
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap()
    }

    fn events(&self) -> Value {
        let store = Store::open_read_only(&self.directory.join("consumer.db")).unwrap();
        store.verify_chain().unwrap();
        serde_json::to_value(store.events(None).unwrap()).unwrap()
    }

    fn outsider(&mut self, scoped: bool) -> Caller {
        let (principal, credential) = self.api.create_principal().unwrap();
        if scoped {
            self.api
                .allow_workflow(&principal, "independent-consumer", &self.revision)
                .unwrap();
        }
        self.api.authenticate(&principal, &credential).unwrap()
    }
}

fn decision(operation: &str, request_id: &str, generation: u32, vote: Decision) -> Request {
    Request::try_from(Command::Decide {
        v: 1,
        operation_id: operation.into(),
        controller_epoch: 1,
        request_id: request_id.into(),
        generation,
        decision: vote,
        comment: Some("Independent local consumer".into()),
    })
    .unwrap()
}

fn continuing(operation: &str) -> Request {
    Request::try_from(Command::Continue {
        v: 1,
        operation_id: operation.into(),
        controller_epoch: 1,
    })
    .unwrap()
}

async fn branch(vote: Decision) {
    let mut consumer = Consumer::new();
    let command = consumer.start_request();
    let admitted = consumer.api.start(&consumer.caller, &command).unwrap();
    let operation = admitted.view.operation_id;
    let admitted_events = consumer.events();
    let joined = consumer.api.start(&consumer.caller, &command).unwrap();
    assert_eq!(joined.view.operation_id, operation);
    assert!(joined.controller.is_none());
    assert_eq!(consumer.events(), admitted_events);
    let mut driver = admitted
        .controller
        .unwrap()
        .into_live(
            &consumer.caller,
            Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .unwrap();
    assert_eq!(
        driver.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    let request = consumer
        .api
        .approvals(&consumer.caller, &operation)
        .unwrap();
    assert_eq!(request.len(), 1);
    let request = &request[0];
    let wait_events = consumer.events();
    assert!(
        wait_events
            .as_array()
            .unwrap()
            .iter()
            .all(|event| !event["kind"].as_str().unwrap().starts_with("Code"))
    );
    assert!(
        consumer
            .api
            .snapshot(&consumer.caller, &operation)
            .unwrap()
            .output
            .is_none()
    );
    let command = decision(&operation, &request.request_id, request.generation, vote);
    let receipt = driver.control().decide(&consumer.caller, &command).unwrap();
    assert!(receipt.continuation_required);
    assert_eq!(receipt.operation.status, FlowStatus::Running);
    // The decision commits HumanInput/Running, without executing the next node.
    let decided_events = consumer.events();
    assert!(
        decided_events
            .as_array()
            .unwrap()
            .iter()
            .all(|event| !event["kind"].as_str().unwrap().starts_with("Code"))
    );
    assert!(
        consumer
            .api
            .snapshot(&consumer.caller, &operation)
            .unwrap()
            .output
            .is_none()
    );
    let repeated = driver.control().decide(&consumer.caller, &command).unwrap();
    assert_eq!(repeated.receipt, receipt.receipt);
    assert_eq!(consumer.events(), decided_events);
    assert_eq!(
        driver
            .continue_operation(&consumer.caller, &continuing(&operation))
            .await
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
    let snapshot = consumer.api.snapshot(&consumer.caller, &operation).unwrap();
    assert_eq!(snapshot.usage.turns, 0, "Code is not an Agent model turn");
    assert_eq!(
        snapshot.output.unwrap().structured,
        json!({"disposition": if vote == Decision::Approve {"release"} else {"retain"}, "checksum":30})
    );
    let closed_events = consumer.events();
    let counts = |kind: &str| {
        closed_events
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["kind"] == kind)
            .count()
    };
    assert_eq!(counts("HumanRequested"), 1);
    assert_eq!(counts("HumanInput"), 1);
    assert_eq!(
        counts("HumanResumed"),
        0,
        "schema10 preserves its original event path"
    );
    assert_eq!(counts("CodeWorkerOwned"), 1);
    assert_eq!(counts("CodeEpisodeClosed"), 1);
    assert_eq!(counts("IntegrationDriverDetached"), 1);
    let before =
        serde_json::to_value(consumer.api.snapshot(&consumer.caller, &operation).unwrap()).unwrap();
    for _ in 0..2 {
        let replay = consumer.start_request();
        let joined = consumer.api.start(&consumer.caller, &replay).unwrap();
        assert_eq!(joined.view.operation_id, operation);
        assert!(joined.controller.is_none());
        assert_eq!(consumer.events(), closed_events);
        assert_eq!(
            serde_json::to_value(consumer.api.snapshot(&consumer.caller, &operation).unwrap())
                .unwrap(),
            before
        );
    }
}

#[tokio::test]
async fn independent_consumer_approve_wait_decide_continue_real_worker() {
    branch(Decision::Approve).await;
}

#[tokio::test]
async fn independent_consumer_reject_branch_and_idempotent_terminal_reads() {
    branch(Decision::Reject).await;
}

#[tokio::test]
async fn independent_consumer_wrong_owner_scope_and_generation_do_not_write() {
    let mut consumer = Consumer::new();
    let no_scope = consumer.outsider(false);
    let wrong_owner = consumer.outsider(true);
    let before = consumer.events();
    let start = consumer.start_request();
    assert!(matches!(
        consumer.api.start(&no_scope, &start),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(consumer.events(), before);
    let admitted = consumer.api.start(&consumer.caller, &start).unwrap();
    let operation = admitted.view.operation_id;
    let mut driver = admitted
        .controller
        .unwrap()
        .into_live(
            &consumer.caller,
            Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .unwrap();
    assert_eq!(
        driver.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    let pending = consumer
        .api
        .approvals(&consumer.caller, &operation)
        .unwrap();
    let pending = &pending[0];
    let valid = decision(
        &operation,
        &pending.request_id,
        pending.generation,
        Decision::Reject,
    );
    let unchanged = consumer.events();
    assert!(matches!(
        consumer.api.snapshot(&wrong_owner, &operation),
        Err(Error::PermissionDenied)
    ));
    assert!(matches!(
        driver.control().decide(&wrong_owner, &valid),
        Err(Error::PermissionDenied)
    ));
    assert!(matches!(
        driver.control().decide(&no_scope, &valid),
        Err(Error::PermissionDenied)
    ));
    let mismatched = decision(
        &operation,
        &pending.request_id,
        pending.generation + 1,
        Decision::Reject,
    );
    assert!(matches!(
        driver.control().decide(&consumer.caller, &mismatched),
        Err(Error::Conflict)
    ));
    assert!(
        Request::try_from(Command::Decide {
            v: 1,
            operation_id: operation.clone(),
            controller_epoch: 1,
            request_id: pending.request_id.clone(),
            generation: 0,
            decision: Decision::Reject,
            comment: None,
        })
        .is_err()
    );
    assert_eq!(consumer.events(), unchanged);
    driver.control().decide(&consumer.caller, &valid).unwrap();
    assert_eq!(
        driver
            .continue_operation(&consumer.caller, &continuing(&operation))
            .await
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
}
