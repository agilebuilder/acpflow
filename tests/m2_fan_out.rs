#![cfg(feature = "test-hooks")]
use acpflow::{definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};

fn definition(root: &Path, max: usize, concurrency: usize, policy: &str) -> LoadedDefinition {
    let value = json!({
        "acpflow_version":"1", "flow":{"id":"foreach","contract_version":"1"},
        "runtimes":{"agent":{"command":env!("CARGO_BIN_EXE_acp-test-agent"),"args":[]}},
        "nodes":[{"id":"map","type":"agent","runtime":"agent",
            "fan_out":{"items":"flow.input.items","max_items":max,"concurrency":concurrency,"failure_policy":policy},
            "input":{"template":"{{item}}"},"output_contract":{"structured":"none"},"limits":{"timeout":"10s"}}],
        "edges":[{"id":"enter","from":"start","to":"map"},{"id":"exit","from":"map","to":"end"}]
    });
    std::fs::write(root.join("flow.json"), value.to_string()).unwrap();
    LoadedDefinition::load(&root.join("flow.json")).unwrap()
}
fn engine(db: &Path) -> Engine {
    Engine::new(Store::open(db).unwrap(), Arc::new(|_| Ok(())))
}

#[tokio::test]
async fn collection_empty_invalid_and_limit_are_decided_before_dispatch() {
    for (items, expected) in [
        (json!([]), FlowStatus::Succeeded),
        (json!([1, 2, 3]), FlowStatus::Failed),
        (json!("invalid"), FlowStatus::Failed),
        (Value::Null, FlowStatus::Failed),
    ] {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("state.db");
        let definition = definition(root.path(), 2, 2, "fail_fast");
        let engine = engine(&db);
        engine
            .create("flow", &definition, &json!({"items":items}), root.path())
            .unwrap();
        let outcome = engine.drive("flow").await.unwrap();
        assert_eq!(outcome.status, expected);
        let store = Store::open(&db).unwrap();
        assert!(store.fan_out_children("flow:map", 1).unwrap().is_empty());
        assert!(
            !store
                .events(None)
                .unwrap()
                .iter()
                .any(|e| e.kind == "prompt_dispatch")
        );
        if expected == FlowStatus::Succeeded {
            assert_eq!(outcome.output.unwrap().structured, json!([]));
        }
        acpflow::recovery::scan(&store).unwrap();
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn children_have_ordered_envelopes_independent_sessions_and_zero_parent_usage() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let definition = definition(root.path(), 4, 2, "collect");
    let engine = engine(&db);
    engine
        .create(
            "flow",
            &definition,
            &json!({"items":["one","two","three"]}),
            root.path(),
        )
        .unwrap();
    let outcome = engine.drive("flow").await.unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    let output = outcome.output.unwrap();
    assert_eq!(output.usage.input_tokens, Some(0));
    let store = Store::open(&db).unwrap();
    let children = store.fan_out_children("flow:map", 1).unwrap();
    assert_eq!(children.len(), 3);
    let envelopes = output.structured.as_array().unwrap();
    let mut sessions = std::collections::BTreeSet::new();
    for (index, id) in children.iter().enumerate() {
        let nodes = store.nodes(id).unwrap();
        let node = &nodes[0];
        assert_eq!(
            envelopes[index],
            node.output_envelope.as_ref().unwrap().as_value().unwrap()
        );
        assert_eq!(
            node.input_snapshot.as_deref(),
            Some(["one", "two", "three"][index])
        );
        assert!(sessions.insert(node.resume_token.clone().unwrap()));
        assert_eq!(
            store
                .events(Some(id))
                .unwrap()
                .iter()
                .filter(|e| e.kind == "prompt_dispatch")
                .count(),
            1
        );
    }
    assert!(
        !store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "prompt_dispatch")
    );
    acpflow::recovery::scan(&store).unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn fail_fast_stops_new_indices_collect_keeps_failure_envelope() {
    for policy in ["fail_fast", "collect"] {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("state.db");
        let definition = definition(root.path(), 3, 1, policy);
        let engine = engine(&db);
        engine
            .create(
                "flow",
                &definition,
                &json!({"items":["TEST_DIE_ONCE","second","third"]}),
                root.path(),
            )
            .unwrap();
        let outcome = engine.drive("flow").await.unwrap();
        let store = Store::open(&db).unwrap();
        if policy == "fail_fast" {
            assert_eq!(outcome.status, FlowStatus::Failed);
            assert_eq!(store.fan_out_children("flow:map", 1).unwrap().len(), 1);
        } else {
            assert_eq!(outcome.status, FlowStatus::Succeeded);
            let output = outcome.output.unwrap();
            assert_eq!(output.structured.as_array().unwrap().len(), 3);
            assert_eq!(output.structured[0]["stop_reason"], "error");
        }
        acpflow::recovery::scan(&store).unwrap();
        engine.shutdown().await;
    }
}

#[test]
fn definition_rejects_unbounded_or_out_of_scope_foreach_templates() {
    for (max, concurrency) in [(0, 1), (1, 0), (1, 17)] {
        let root = tempfile::tempdir().unwrap();
        let result =
            std::panic::catch_unwind(|| definition(root.path(), max, concurrency, "collect"));
        assert!(result.is_err());
    }
    let input = json!({"external":"stable"});
    let completed = std::collections::BTreeMap::new();
    let ctx = acpflow::template::Context {
        flow_input: &input,
        completed: &completed,
    };
    assert_eq!(
        acpflow::template::render_item(
            "{{index}}/{{item.name}}/{{flow.input.external}}",
            &ctx,
            &json!({"name":"{{index}}"}),
            2
        )
        .unwrap(),
        "2/{{index}}/stable"
    );
    assert!(acpflow::template::references("{{item}}").is_err());
}
