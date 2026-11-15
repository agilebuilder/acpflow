use acpflow::{
    Error, definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store,
};
use serde_json::json;
use std::{path::Path, sync::Arc};

fn definition(root: &Path) -> LoadedDefinition {
    std::fs::write(
        root.join("approval.yaml"),
        r#"
acpflow_version: "1"
flow: { id: approval, contract_version: "1" }
runtimes: {}
nodes:
  - id: review
    type: approval
    input: { template: "Review {{flow.input.text}}" }
    approve_edge: yes
    reject_edge: no
edges:
  - { id: enter, from: start, to: review }
  - { id: yes, from: review, to: end }
  - { id: no, from: review, to: end }
"#,
    )
    .unwrap();
    LoadedDefinition::load(&root.join("approval.yaml")).unwrap()
}
#[tokio::test]
async fn approval_survives_process_boundary_and_decisions_are_idempotent() {
    for approved in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let definition = definition(dir.path());
        let engine = Engine::new(Store::open(&path).unwrap(), Arc::new(|_| Ok(())));
        engine
            .create(
                "flow",
                &definition,
                &json!({"text":"business data","api_key":"credential-123"}),
                &dir.path().join("work"),
            )
            .unwrap();
        assert_eq!(
            engine.drive("flow").await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        engine.shutdown().await;
        drop(engine);
        let mut store = Store::open(&path).unwrap();
        let requests = store.pending_approvals(None).unwrap();
        assert_eq!(requests.len(), 1);
        let details = store.approval_details(&requests[0].request_id).unwrap();
        assert_eq!(details["content_notice"], "untrusted_business_content");
        assert_eq!(details["authorization_scope"]["kind"], "workflow_approval");
        assert!(
            store
                .approval_details(&requests[0].request_id)
                .unwrap()
                .to_string()
                .contains("business data")
        );
        assert!(
            store
                .decide("flow:review", None, approved, "private review comment")
                .unwrap()
                .inserted
        );
        assert!(
            !store
                .decide("flow:review", None, approved, "private review comment")
                .unwrap()
                .inserted
        );
        assert!(matches!(
            store.decide("flow:review", None, !approved, "private review comment"),
            Err(Error::Conflict)
        ));
        drop(store);
        let engine = Engine::new(Store::open(&path).unwrap(), Arc::new(|_| Ok(())));
        let result = engine.drive("flow").await.unwrap();
        assert_eq!(result.status, FlowStatus::Succeeded);
        assert_eq!(result.output.unwrap().structured["approved"], approved);
        engine.shutdown().await;
        drop(engine);
        let mut store = Store::open(&path).unwrap();
        assert!(
            !store
                .decide("flow:review", None, approved, "private review comment")
                .unwrap()
                .inserted
        );
        let events = serde_json::to_string(&store.events(None).unwrap()).unwrap();
        assert!(!events.contains("private review comment"));
        assert!(!events.contains("credential-123"));
        assert_eq!(
            store
                .events(None)
                .unwrap()
                .iter()
                .filter(|e| e.kind == "HumanInput")
                .count(),
            1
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
}

#[tokio::test]
async fn cancel_wins_and_waiting_request_tampering_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let engine = Engine::new(Store::open(&path).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create(
            "flow",
            &definition(dir.path()),
            &json!({"text":"task"}),
            &dir.path().join("work"),
        )
        .unwrap();
    engine.drive("flow").await.unwrap();
    let mut store = Store::open(&path).unwrap();
    store
        .terminate("flow", FlowStatus::Cancelled, "external_cancel")
        .unwrap();
    assert!(matches!(
        store.decide("flow:review", None, true, ""),
        Err(Error::Conflict)
    ));
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Cancelled
    );
    engine.shutdown().await;
    drop(engine);
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute("UPDATE human_requests SET request_json='{}'", [])
        .unwrap();
    assert!(matches!(
        acpflow::recovery::scan(&store),
        Err(Error::Corrupt)
    ));
}
