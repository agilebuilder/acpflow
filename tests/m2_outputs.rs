use acpflow::{
    Error,
    definition::LoadedDefinition,
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    recovery,
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};

fn load(dir: &std::path::Path, outputs: Value, schema: Option<Value>) -> LoadedDefinition {
    let mut flow = json!({"id":"outputs","contract_version":"1"});
    if !outputs.is_null() {
        flow["outputs"] = outputs;
    }
    if let Some(schema) = schema {
        std::fs::write(
            dir.join("result.json"),
            serde_json::to_vec(&schema).unwrap(),
        )
        .unwrap();
        flow["output_schema"] = schema;
    }
    let definition = json!({"acpflow_version":"1","flow":flow,"runtimes":{"r":{"command":"unused"}},"nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":"fixed"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"a"},{"id":"e","from":"a","to":"end"}]});
    std::fs::write(
        dir.join("flow.yaml"),
        serde_json::to_vec(&definition).unwrap(),
    )
    .unwrap();
    LoadedDefinition::load(&dir.join("flow.yaml")).unwrap()
}
fn complete(store: &mut Store, flow: &str, structured: Value) {
    let id = format!("{flow}:a");
    store.start_node(&id, "frozen").unwrap();
    let mut envelope = Envelope::normalize(
        EnvelopeMeta {
            node_id: "a".into(),
            attempt: 1,
            events_ref: "eventlog://test".into(),
            started_at: "start".into(),
            finished_at: "finish".into(),
        },
        "body".into(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap();
    envelope.structured = structured;
    store.complete_node(&id, &envelope).unwrap();
}

#[test]
fn outputs_are_frozen_atomic_and_recovered_without_another_evaluation() {
    let dir = tempfile::tempdir().unwrap();
    let definition = load(
        dir.path(),
        json!([{"name":"answer","from":"nodes.a.output.structured.answer"}]),
        None,
    );
    let db = dir.path().join("state.db");
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("f", &definition, &json!({}), dir.path())
        .unwrap();
    assert_eq!(
        store
            .flow("f")
            .unwrap()
            .definition
            .engine_semantics
            .as_deref(),
        Some("m2-1.4/v1")
    );
    complete(&mut store, "f", json!({"answer":null}));
    let physical = store.node("f:a").unwrap();
    assert!(
        physical
            .raw_output_envelope()
            .unwrap()
            .contains("\"error_class\":null")
    );
    store
        .advance("f:a", "end", json!({"sequential":true}))
        .unwrap();
    assert_eq!(store.flow("f").unwrap().status, FlowStatus::Succeeded);
    let raw = store.flow_output_raw("f").unwrap().unwrap();
    let output = store.flow_output("f").unwrap().unwrap();
    assert_eq!(output.node_id, "@end");
    assert_eq!(output.structured, json!({"answer":null}));
    assert_eq!(output.usage.input_tokens, Some(0));
    assert_eq!(
        output.structured_provenance.as_deref(),
        Some("flow_outputs")
    );
    assert!(
        !store
            .advance("f:a", "end", json!({"sequential":true}))
            .unwrap()
            .inserted
    );
    recovery::scan(&store).unwrap();
    let count = store.events(Some("f")).unwrap().len();
    drop(store);
    std::fs::write(dir.path().join("flow.yaml"), "changed after freezing").unwrap();
    let store = Store::open(&db).unwrap();
    assert_eq!(store.flow_output_raw("f").unwrap().unwrap(), raw);
    assert_eq!(store.events(Some("f")).unwrap().len(), count);
    recovery::scan(&store).unwrap();
}

#[test]
fn missing_fields_and_schema_mismatch_fail_before_success() {
    for (structured, schema) in [
        (json!({}), None),
        (
            json!({"answer":null}),
            Some(json!({"type":"object","properties":{"answer":{"type":"number"}}})),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let definition = load(
            dir.path(),
            json!([{"name":"answer","from":"nodes.a.output.structured.answer"}]),
            schema,
        );
        let mut store = Store::open(&dir.path().join("state.db")).unwrap();
        store
            .create_flow("f", &definition, &json!({}), dir.path())
            .unwrap();
        complete(&mut store, "f", structured);
        store.advance("f:a", "end", json!({})).unwrap();
        assert_eq!(store.flow("f").unwrap().status, FlowStatus::Failed);
        assert!(store.flow_output("f").unwrap().is_none());
        let events = store.events(Some("f")).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind == "FlowOutputFailed")
                .count(),
            1
        );
        assert!(!events.iter().any(|e| e.kind == "FlowOutputsEvaluated"));
        recovery::scan(&store).unwrap();
    }
}

#[test]
fn empty_mapping_differs_from_omission_and_cancel_wins() {
    for (outputs, expected_node, expected_structure) in [
        (json!([]), "@end", json!({})),
        (Value::Null, "a", json!({"answer":7})),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let definition = load(dir.path(), outputs, None);
        let mut store = Store::open(&dir.path().join("state.db")).unwrap();
        store
            .create_flow("f", &definition, &json!({}), dir.path())
            .unwrap();
        complete(&mut store, "f", json!({"answer":7}));
        store.advance("f:a", "end", json!({})).unwrap();
        let output = store.flow_output("f").unwrap().unwrap();
        assert_eq!(output.node_id, expected_node);
        assert_eq!(output.structured, expected_structure);
        store
            .create_flow("cancel", &definition, &json!({}), dir.path())
            .unwrap();
        complete(&mut store, "cancel", json!({"answer":7}));
        store
            .terminate("cancel", FlowStatus::Cancelled, "explicit")
            .unwrap();
        assert!(
            !store
                .advance("cancel:a", "end", json!({}))
                .unwrap()
                .inserted
        );
        assert!(store.flow_output("cancel").unwrap().is_none());
        recovery::scan(&store).unwrap();
    }
}

#[test]
fn mutable_result_and_source_references_cannot_replace_the_event_anchor() {
    for query in [
        "UPDATE flow_results SET sources='[]'",
        "UPDATE flow_results SET envelope_hash='forged'",
        "DELETE FROM flow_results",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let definition = load(
            dir.path(),
            json!([{"name":"answer","from":"nodes.a.output.structured.answer"}]),
            None,
        );
        let db = dir.path().join("state.db");
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow("f", &definition, &json!({}), dir.path())
            .unwrap();
        complete(&mut store, "f", json!({"answer":7}));
        store.advance("f:a", "end", json!({})).unwrap();
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(query, [])
            .unwrap();
        assert!(matches!(store.flow_output("f"), Err(Error::Corrupt)));
        assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    }
}
