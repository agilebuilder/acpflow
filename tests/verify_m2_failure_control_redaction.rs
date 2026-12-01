//! Exact Engine failure references survive redaction; business lookalikes do not.
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    event::NewEvent,
    recovery,
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};

const FLOW: &str = "independent-secret";
const ROUTE: &str = concat!("sk-", "IndependentControlRoute1234");

fn definition(root: &Path) -> LoadedDefinition {
    let file = root.join("definition.json");
    std::fs::write(
        &file,
        serde_json::to_vec(&json!({
            "acpflow_version":"1", "flow":{"id":"control-route","contract_version":"1",
                "outputs":[{"name":"missing","from":"nodes.handled.output.structured.absent"}]},
            "runtimes":{},
            "nodes":[
                {"type":"code","id":"broken","input":{"source":"flow.input"},
                    "code":"throw new Error('public deliberate failure');",
                    "limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":4096},
                    "on_failure":{"route":ROUTE}},
                {"type":"code","id":"handled","input":{"source":"flow.input"},
                    "code":"return {handled:true};",
                    "limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}}
            ],
            "edges":[{"id":"entry","from":"start","to":"broken"},
                {"id":"ordinary","from":"broken","to":"handled"},
                {"id":ROUTE,"from":"broken","to":"handled"},
                {"id":"finish","from":"handled","to":"end"}]
        }))
        .unwrap(),
    )
    .unwrap();
    LoadedDefinition::load(&file).unwrap()
}

fn event_bytes(store: &Store) -> Vec<u8> {
    serde_json::to_vec(&store.events(Some(FLOW)).unwrap()).unwrap()
}

#[tokio::test]
async fn independent_code_route_keeps_nested_control_bytes_and_missing_outputs_fail_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let definition = definition(root.path());
    let db = root.path().join("engine.sqlite3");
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create(FLOW, &definition, &json!({}), root.path())
        .unwrap();
    let driven = engine.drive(FLOW).await;
    engine.shutdown().await;
    assert_eq!(driven.unwrap().status, FlowStatus::Failed);
    drop(engine);
    let store = Store::open(&db).unwrap();
    recovery::scan(&store).unwrap();
    let nodes = store.nodes(FLOW).unwrap();
    let broken = nodes.iter().find(|n| n.node_id == "broken").unwrap();
    let handled = nodes.iter().find(|n| n.node_id == "handled").unwrap();
    assert_eq!(broken.status, NodeStatus::Failed);
    assert_eq!(handled.status, NodeStatus::Succeeded);
    assert_eq!(
        handled.output_envelope.as_ref().unwrap().structured,
        json!({"handled":true})
    );
    let events = store.events(Some(FLOW)).unwrap();
    let routed = events
        .iter()
        .find(|e| e.kind == "NodeFailedRouted")
        .unwrap();
    let selected = events
        .iter()
        .find(|e| {
            e.kind == "EdgeSelected" && e.node_instance_id.as_deref() == Some(broken.id.as_str())
        })
        .unwrap();
    assert_eq!(
        selected.payload["decision"]["failure_event"],
        json!(routed.event_id)
    );
    assert_eq!(selected.payload["decision"]["edge"], json!(ROUTE));
    assert_eq!(routed.payload["edge_id"], json!(ROUTE));
    assert!(!routed.event_id.contains("REDACTED"));
    assert!(routed.event_id.starts_with("independent-secret:"));
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "NodeFailedRouted")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "FlowOutputFailed")
            .count(),
        1
    );
    assert!(!events.iter().any(|e| e.kind == "FlowOutputsEvaluated"));
    assert!(store.flow_output_raw(FLOW).unwrap().is_none());
    let resolution =
        serde_json::to_value(store.failure_resolution(&broken.id).unwrap().unwrap()).unwrap();
    let ledger = store.code_ledger(&broken.id).unwrap().unwrap();
    assert!(
        ledger.sealed
            && ledger.owner.is_none()
            && ledger.episode.is_none()
            && ledger.reserved.is_empty()
    );
    let history = event_bytes(&store);
    let frozen = serde_json::to_vec(&store.flow(FLOW).unwrap().definition).unwrap();
    drop(store);
    let reopened = Store::open(&db).unwrap();
    recovery::scan(&reopened).unwrap();
    assert_eq!(event_bytes(&reopened), history);
    assert_eq!(
        serde_json::to_vec(&reopened.flow(FLOW).unwrap().definition).unwrap(),
        frozen
    );
    assert_eq!(reopened.code_ledger(&broken.id).unwrap().unwrap(), ledger);
    assert_eq!(
        serde_json::to_value(reopened.failure_resolution(&broken.id).unwrap().unwrap()).unwrap(),
        resolution
    );
    assert_eq!(reopened.flow(FLOW).unwrap().status, FlowStatus::Failed);
}

#[test]
fn independent_business_nested_decision_and_schema_names_do_not_gain_control_exemptions() {
    let root = tempfile::tempdir().unwrap();
    let definition = definition(root.path());
    let mut store = Store::open(&root.path().join("engine.sqlite3")).unwrap();
    store
        .create_flow(FLOW, &definition, &json!({}), root.path())
        .unwrap();
    let payload = json!({
        "decision":{"failure_event":"independent-secret:public-reference",
            "edge":ROUTE,"loop_edge":ROUTE,"description":"secret=public-business-text"},
        "schema":{"properties":{"decision":{"description":"secret=public-schema-text",
            "failure_event":"independent-secret:public-free-reference","edge":ROUTE,"loop_edge":ROUTE}}}
    });
    store
        .record(NewEvent {
            event_id: "business-lookalike".into(),
            flow_instance_id: FLOW.into(),
            node_instance_id: None,
            kind: "session_update".into(),
            payload,
        })
        .unwrap();
    let events = store.events(Some(FLOW)).unwrap();
    let event = events
        .iter()
        .find(|e| e.event_id == "business-lookalike")
        .unwrap();
    let encoded = serde_json::to_string(&event.payload).unwrap();
    for original in [
        "public-reference",
        ROUTE,
        "public-business-text",
        "public-schema-text",
        "public-free-reference",
    ] {
        assert!(!encoded.contains(original));
    }
    assert!(encoded.contains("[REDACTED]"));
    assert_ne!(
        event.payload["decision"]["edge"],
        Value::String(ROUTE.into())
    );
    assert_ne!(
        event.payload["schema"]["properties"]["decision"]["loop_edge"],
        Value::String(ROUTE.into())
    );
    store.verify_chain().unwrap();
}
