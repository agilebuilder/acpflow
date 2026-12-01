//! Durable DTO/path regression, including short-credential redaction collisions.
use acpflow::{definition::LoadedDefinition, event::NewEvent, store::Store};
use serde_json::{Value, json};

#[test]
fn diagnostic_metadata_survives_only_at_validated_machine_paths() {
    let dir = tempfile::tempdir().unwrap();
    let definition = json!({"acpflow_version":"1","flow":{"id":"diagnostics","contract_version":"1"},
        "runtimes":{"local":{"command":"not-executed"}},
        "nodes":[{"id":"check","type":"agent","runtime":"local","input":{"template":"unused"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"begin","from":"start","to":"check"},{"id":"finish","from":"check","to":"end"}]});
    let path = dir.path().join("flow.json");
    std::fs::write(&path, definition.to_string()).unwrap();
    let loaded = LoadedDefinition::load(&path).unwrap();
    let db = dir.path().join("state.db");
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("diagnostics", &loaded, &json!({"secret":"rpc"}), dir.path())
        .unwrap();
    let old = serde_json::to_value(store.events(Some("diagnostics")).unwrap()).unwrap();
    let dto = json!({"schema_version":1,"connection_id":"27d620d3-7a16-403c-b267-6165c4a8e281",
        "phase":"prompt","category":"rpc_or_sdk_error","rpc_code":-32603,"rpc_code_state":"known",
        "termination_trigger":null,"owned_wait_result":null,"native_exit_code":null});
    let mut foreground = dto.clone();
    foreground["attempt"] = json!(1);
    foreground["turn_id"] = json!("8d576a2d-9137-4f41-bdbb-0fb2d937a615");
    let rows = [
        (
            "foreground",
            "agent_connection_diagnostic",
            foreground.clone(),
        ),
        (
            "owner",
            "process_exit",
            json!({"pid":123,"connection_diagnostic":dto,"text":"rpc"}),
        ),
        (
            "business",
            "session_update",
            json!({"connection_diagnostic":dto}),
        ),
        ("malformed", "agent_connection_diagnostic", {
            let mut bad = foreground.clone();
            bad["category"] = json!("rpc-canary");
            bad
        }),
    ];
    for (id, kind, payload) in rows {
        store
            .record(NewEvent {
                event_id: id.into(),
                flow_instance_id: "diagnostics".into(),
                node_instance_id: None,
                kind: kind.into(),
                payload,
            })
            .unwrap();
    }
    let events = store.events(Some("diagnostics")).unwrap();
    assert_eq!(
        serde_json::to_value(&events[..old.as_array().unwrap().len()]).unwrap(),
        old
    );
    let event = |id: &str| events.iter().find(|event| event.event_id == id).unwrap();
    assert_eq!(event("foreground").payload, foreground);
    assert_eq!(event("owner").payload["connection_diagnostic"], dto);
    assert_eq!(event("owner").payload["text"], "[REDACTED]");
    assert_ne!(event("business").payload["connection_diagnostic"], dto);
    assert_eq!(event("malformed").payload["category"], "[REDACTED]-canary");
    for event in &events {
        assert_eq!(event.calculate_hash().unwrap(), event.hash);
    }
    drop(store);
    let reopened = Store::open_read_only(&db).unwrap();
    let actual: Value =
        serde_json::to_value(reopened.events(Some("diagnostics")).unwrap()).unwrap();
    assert_eq!(actual, serde_json::to_value(events).unwrap());
}
