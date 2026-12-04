#![cfg(all(feature = "integration", feature = "test-hooks"))]
use acpflow::{
    definition::LoadedDefinition,
    integration::{facade::Integration, request::Request},
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::sync::Arc;
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

#[tokio::test]
async fn actual_permission_is_decided_once_and_consumed_only_by_explicit_continue() {
    for choice in ["approve", "reject"] {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("engine.db");
        let definition = json!({"acpflow_version":"1","flow":{"id":"permission-core","contract_version":"1"},"runtimes":{"peer":{"command":env!("CARGO_BIN_EXE_acp-test-agent"),"idle_ttl":"5m"}},"nodes":[{"id":"work","type":"agent","runtime":"peer","input":{"template":"TEST_PERMISSION"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"e","from":"work","to":"end"}]});
        let source = root.path().join("flow.json");
        std::fs::write(&source, definition.to_string()).unwrap();
        let loaded = LoadedDefinition::load(&source).unwrap();
        let workspace = root.path().join("work");
        std::fs::create_dir(&workspace).unwrap();
        let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
        let revision = api
            .register_permission_workflow("permission", &loaded, &workspace)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "permission", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let mut receipt=api.start(&caller,&request(json!({"v":1,"action":"start","workflow":"permission","revision":revision,"input":{},"idempotencyKey":"once"}))).unwrap();
        let mut live = receipt
            .controller
            .take()
            .unwrap()
            .into_live(&caller, Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(
            live.drive_initial().await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let pending = api
            .interactions(&caller, &receipt.view.operation_id)
            .unwrap();
        assert_eq!(pending.len(), 1);
        let p = &pending[0];
        assert_eq!(p.kind, "permission");
        assert!(
            api.approvals(&caller, &receipt.view.operation_id)
                .unwrap()
                .is_empty()
        );
        assert!(!workspace.join("approved.txt").exists());
        let control = live.control();
        let decide = request(
            json!({"v":1,"action":"decide","operationId":p.operation_id,"controllerEpoch":p.controller_epoch,"requestId":p.request_id,"generation":p.generation,"decision":choice}),
        );
        let first = control.decide(&caller, &decide).unwrap();
        assert_eq!(first.receipt.kind, "permission");
        assert!(first.continuation_required);
        assert_eq!(
            control.decide(&caller, &decide).unwrap().receipt,
            first.receipt
        );
        assert!(!workspace.join("approved.txt").exists());
        let foreign = api.authenticate(&principal, &credential).unwrap();
        assert!(control.decide(&foreign, &decide).is_err());
        let next = request(
            json!({"v":1,"action":"continue","operationId":p.operation_id,"controllerEpoch":p.controller_epoch}),
        );
        let outcome = live.continue_operation(&caller, &next).await.unwrap();
        assert_eq!(
            outcome.status,
            if choice == "approve" {
                FlowStatus::Succeeded
            } else {
                FlowStatus::Failed
            },
            "{:#?}",
            Store::open_read_only(&db)
                .unwrap()
                .events(None)
                .unwrap()
                .iter()
                .filter(|e| e.kind == "NodeFailed")
                .map(|e| e.payload.clone())
                .collect::<Vec<_>>()
        );
        let store = Store::open_read_only(&db).unwrap();
        let events = store.events(None).unwrap();
        assert_eq!(events.iter().filter(|e| e.kind == "HumanInput").count(), 1);
        if choice == "approve" {
            assert_eq!(outcome.output.unwrap().text, "first=true,second=false");
            assert_eq!(
                std::fs::read_to_string(workspace.join("approved.txt")).unwrap(),
                "approved content"
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "PermissionConsumed")
                    .count(),
                1
            );
            assert_eq!(
                store.human_request(&p.request_id).unwrap().unwrap().status,
                "consumed"
            );
        } else {
            assert!(!workspace.join("approved.txt").exists());
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "PermissionConsumed")
                    .count(),
                0
            );
        }
        acpflow::recovery::scan(&store).unwrap();
    }
}
