#![cfg(feature = "test-hooks")]
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    permission::{ExecutionPolicy, HostDecision, PermissionPolicy},
    state::FlowStatus,
    store::Store,
};
use serde_json::json;
use std::{path::Path, sync::Arc, time::Duration};

fn fixture(root: &Path, task: &str) -> LoadedDefinition {
    let flow = json!({"acpflow_version":"1","flow":{"id":"permissions","contract_version":"1"},"runtimes":{"test":{"command":env!("CARGO_BIN_EXE_acp-test-agent"),"args":[],"idle_ttl":"5m"}},"nodes":[{"id":"work","type":"agent","runtime":"test","input":{"template":task},"output_contract":{"structured":"none"},"limits":{"timeout":"10s"}}],"edges":[{"id":"enter","from":"start","to":"work"},{"id":"done","from":"work","to":"end"}]});
    std::fs::write(root.join("flow.json"), flow.to_string()).unwrap();
    LoadedDefinition::load(&root.join("flow.json")).unwrap()
}

#[tokio::test]
async fn human_permission_survives_connection_restart_and_changed_call_id() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create(
            "flow",
            &fixture(dir.path(), "TEST_PERMISSION"),
            &json!({}),
            &dir.path().join("work"),
        )
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(15), engine.drive("flow"))
            .await
            .unwrap()
            .unwrap()
            .status,
        FlowStatus::WaitingHuman
    );
    engine.shutdown().await;
    drop(engine);
    let mut store = Store::open(&db).unwrap();
    let request = store.node_request("flow:work").unwrap().unwrap();
    assert!(store.decide("flow:work", None, true, "").is_err());
    store
        .decide("flow:work", Some(&request.request_id), true, "")
        .unwrap();
    assert!(store.active_elapsed("flow:work").unwrap() < Duration::from_secs(2));
    drop(store);
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    let result = tokio::time::timeout(Duration::from_secs(15), engine.drive("flow"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    assert_eq!(result.output.unwrap().text, "first=true,second=false");
    engine.shutdown().await;
    let store = Store::open(&db).unwrap();
    assert_eq!(
        store.node_request("flow:work").unwrap().unwrap().status,
        "consumed"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("work/approved.txt")).unwrap(),
        "approved content"
    );
    assert_eq!(
        store
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "HumanRequested")
            .count(),
        1
    );
    acpflow::recovery::scan(&store).unwrap();
}

#[tokio::test]
async fn host_mock_three_results_and_auto_are_executable() {
    for (policy, host) in [
        (PermissionPolicy::Auto, HostDecision::Pending),
        (PermissionPolicy::Host, HostDecision::Approve),
        (PermissionPolicy::Host, HostDecision::Reject),
        (PermissionPolicy::Host, HostDecision::Pending),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(()))).with_policy(
            ExecutionPolicy {
                permission_policy: policy,
                simulated_host: host,
            },
        );
        engine
            .create(
                "flow",
                &fixture(dir.path(), "TEST_PERMISSION"),
                &json!({}),
                &dir.path().join("work"),
            )
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(15), engine.drive("flow"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.status,
            match (policy, host) {
                (PermissionPolicy::Host, HostDecision::Reject) => FlowStatus::Failed,
                (PermissionPolicy::Host, HostDecision::Pending) => FlowStatus::WaitingHuman,
                _ => FlowStatus::Succeeded,
            }
        );
        if policy == PermissionPolicy::Host && host == HostDecision::Approve {
            assert_eq!(result.output.unwrap().text, "first=true,second=false");
        }
        engine.shutdown().await;
        acpflow::recovery::scan(&Store::open(&db).unwrap()).unwrap();
    }
}

#[tokio::test]
async fn auto_cannot_override_workspace_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let engine =
        Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(()))).with_policy(ExecutionPolicy {
            permission_policy: PermissionPolicy::Auto,
            simulated_host: HostDecision::Pending,
        });
    engine
        .create(
            "flow",
            &fixture(dir.path(), "TEST_PERMISSION_ESCAPE"),
            &json!({}),
            &dir.path().join("work"),
        )
        .unwrap();
    engine.drive("flow").await.unwrap();
    assert!(!dir.path().join("outside.txt").exists());
    engine.shutdown().await;
}
