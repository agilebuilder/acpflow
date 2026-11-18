use acpflow::{definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store};
use serde_json::json;
use std::sync::Arc;

fn definition(root: &std::path::Path, exit: &str, max: u32) -> LoadedDefinition {
    let value = json!({"acpflow_version":"1","flow":{"id":"loop","contract_version":"1"},"runtimes":{},
        "nodes":[{"id":"review","type":"code","input":{"source":"flow.input"},"code":"return {round: input.structured.round+1, pass: input.structured.round>=1};","limits":{"timeout_ms":3000}}],
        "loop_region":{"id":"refine","max_iterations":max,"exit_gate":exit,"body":["nodes.review"],"on_exhausted":"exhausted"},
        "edges":[{"id":"enter","from":"start","to":"review"},{"id":"done","from":"review","to":"end"},{"id":"exhausted","from":"review","to":"end"}]});
    std::fs::write(root.join("flow.json"), value.to_string()).unwrap();
    LoadedDefinition::load(&root.join("flow.json")).unwrap()
}
#[tokio::test]
async fn code_loop_rebinds_only_previous_envelope_and_true_wins_at_maximum() {
    for (exit, expected_route) in [
        ("nodes.review.output.structured.pass == true", "done"),
        ("false", "exhausted"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("state.db");
        let definition = definition(root.path(), exit, 2);
        let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
            .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
        engine
            .create(
                "flow",
                &definition,
                &json!({"structured":{"round":0}}),
                root.path(),
            )
            .unwrap();
        let outcome = engine.drive("flow").await.unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
        assert_eq!(
            outcome.output.unwrap().structured,
            json!({"round":2,"pass":true})
        );
        let store = Store::open(&db).unwrap();
        let nodes = store.nodes("flow").unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(
            nodes
                .iter()
                .map(|n| n.iteration.unwrap())
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(
            nodes
                .iter()
                .all(|n| n.node_id == "review" && n.attempt == 1)
        );
        assert_eq!(
            store.flow("flow").unwrap().input,
            json!({"structured":{"round":0}})
        );
        let first = store.loop_round(&nodes[0]).unwrap().unwrap();
        let second = store.loop_round(&nodes[1]).unwrap().unwrap();
        assert_eq!(first.status, "continued");
        assert_eq!(
            second.input,
            nodes[0]
                .output_envelope
                .as_ref()
                .unwrap()
                .as_value()
                .unwrap()
        );
        assert_eq!(second.edge_id.as_deref(), Some(expected_route));
        assert_ne!(
            nodes[0].output_envelope.as_ref().unwrap().events_ref,
            nodes[1].output_envelope.as_ref().unwrap().events_ref
        );
        acpflow::recovery::scan(&store).unwrap();
        engine.shutdown().await;
    }
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn agent_role_transfers_owner_without_rewriting_old_hint() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.db");
    let mut value = serde_json::to_value(
        definition(
            root.path(),
            "nodes.review.output.structured.pass == true",
            3,
        )
        .definition,
    )
    .unwrap();
    value["runtimes"] = json!({"test":{"command":env!("CARGO_BIN_EXE_acp-test-agent"),"args":[]}});
    value["nodes"].as_array_mut().unwrap().insert(0,json!({"id":"dev","type":"agent","runtime":"test","input":{"template":"round {{flow.input.structured.round}}"},"output_contract":{"structured":"none"},"limits":{"timeout":"10s"}}));
    value["loop_region"]["body"] = json!(["nodes.dev", "nodes.review"]);
    value["edges"] = json!([{"id":"enter","from":"start","to":"dev"},{"id":"review","from":"dev","to":"review"},{"id":"done","from":"review","to":"end"},{"id":"exhausted","from":"review","to":"end"}]);
    std::fs::write(root.path().join("flow.json"), value.to_string()).unwrap();
    let loaded = LoadedDefinition::load(&root.path().join("flow.json")).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create(
            "flow",
            &loaded,
            &json!({"structured":{"round":0}}),
            root.path(),
        )
        .unwrap();
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let store = Store::open(&db).unwrap();
    let nodes = store.nodes("flow").unwrap();
    let agents = nodes
        .iter()
        .filter(|n| n.node_id == "dev")
        .collect::<Vec<_>>();
    assert_eq!(agents.len(), 2);
    assert_eq!(agents[0].resume_token, agents[1].resume_token);
    assert_eq!(agents[0].input_snapshot.as_deref(), Some("round 0"));
    assert_eq!(agents[1].input_snapshot.as_deref(), Some("round 1"));
    let events = store.events(Some("flow")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "LoopSessionTransfer")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "prompt_dispatch")
            .count(),
        2
    );
    assert_eq!(store.flow_metering("flow").unwrap().turns, 2);
    acpflow::recovery::scan(&store).unwrap();
    engine.shutdown().await;
}
