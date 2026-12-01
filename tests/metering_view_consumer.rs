//! Public-consumer checks for actual populations and snapshot-scoped metering.
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    event::NewEvent,
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};

fn load(dir: &Path, doc: Value) -> LoadedDefinition {
    let path = dir.join("consumer.yaml");
    std::fs::write(&path, doc.to_string()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
fn agent(dir: &Path, fan: bool, command: &str) -> LoadedDefinition {
    let mut node = json!({"id":"task","type":"agent","runtime":"worker","input":{"template":"private consumer prompt {{item}}"},
        "output_contract":{"structured":"none"},"limits":{"retry":{"max_attempts":2,"backoff":"exponential"},"timeout":"10s"}});
    if fan {
        node["fan_out"] = json!({"items":"flow.input.items","max_items":3,"concurrency":2,"failure_policy":"fail_fast"});
    } else {
        node["input"] = json!({"template":"PRIVATE_CONSUMER_PROMPT"});
    }
    load(
        dir,
        json!({"acpflow_version":"1","flow":{"id":"consumer-agent","contract_version":"1"},
      "runtimes":{"worker":{"command":command}},"nodes":[node],
      "edges":[{"id":"in","from":"start","to":"task"},{"id":"out","from":"task","to":"end"}]}),
    )
}
fn record(
    s: &mut Store,
    scope: (&str, &str),
    event_id: &str,
    kind: &str,
    attempt: u32,
    source: &str,
    usage: Value,
) {
    let (flow, node) = scope;
    s.record(NewEvent {
        event_id: event_id.into(),
        flow_instance_id: flow.into(),
        node_instance_id: Some(node.into()),
        kind: kind.into(),
        payload: json!({"attempt":attempt,"turn_id":"turn","source":source,"usage":usage}),
    })
    .unwrap();
}
fn serialized<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap()
}
fn worker(store: Store) -> Engine {
    Engine::new(store, Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}

#[test]
fn declared_but_unentered_nodes_do_not_gain_physical_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let def = load(
        dir.path(),
        json!({"acpflow_version":"1","flow":{"id":"zero-population","contract_version":"1"},"runtimes":{},
      "nodes":[{"id":"route","type":"gate","input":{"source":"nodes.calc.output"},"default_edge":"to-human"},
        {"id":"calc","type":"code","input":{"source":"flow.input"},"code":"return input;"},
        {"id":"human","type":"approval","input":{"template":"private"},"approve_edge":"yes","reject_edge":"no"}],
      "edges":[{"id":"start","from":"start","to":"calc"},{"id":"to-gate","from":"calc","to":"route"},
        {"id":"to-human","from":"route","to":"human"},
        {"id":"yes","from":"human","to":"end"},{"id":"no","from":"human","to":"end"}]}),
    );
    let mut s = Store::open(&dir.path().join("state.db")).unwrap();
    s.create_flow("zero", &def, &json!({}), dir.path()).unwrap();
    let view = s.metering_view("zero").unwrap();
    assert_eq!(view.read_schema_version, 1);
    assert_eq!(view.nodes.len(), 1);
    assert_eq!(view.nodes[0].node_id, "calc");
    assert_eq!(view.nodes[0].current_state, Some(NodeStatus::Pending));
    assert_eq!(view.nodes[0].totals.turns, 0);
    assert!(view.turns.is_empty());
    assert!(view.updated_at.is_none());
    assert_eq!(view.logical_nodes.len(), 3);
    for n in &view.logical_nodes {
        assert_eq!(n.totals.turns, 0);
        assert_eq!(n.totals.input_tokens.known_sum, 0);
        assert!(n.totals.input_tokens.complete);
        assert_eq!(n.instantiated, n.node_id == "calc");
        assert_eq!(n.physical_occurrences, if n.instantiated { 1 } else { 0 });
        assert_eq!(n.persisted_attempts, if n.instantiated { 1 } else { 0 });
    }
    assert_eq!(
        serialized(&view.flow_totals),
        serialized(&s.flow_metering("zero").unwrap())
    );
}

#[test]
fn actual_retry_keeps_zero_turn_history_and_latest_partial_components() {
    let dir = tempfile::tempdir().unwrap();
    let def = agent(dir.path(), false, "not-executed");
    let mut s = Store::open(&dir.path().join("state.db")).unwrap();
    s.create_flow("retry", &def, &json!({}), dir.path())
        .unwrap();
    let node = s.nodes("retry").unwrap()[0].id.clone();
    s.start_node(&node, "PRIVATE_PERSISTED_INPUT").unwrap();
    s.fail_node(&node, ErrorClass::Transient, "consumer_failure")
        .unwrap();
    s.retry_node(&node, 2).unwrap();
    s.start_node(&node, "PRIVATE_PERSISTED_INPUT").unwrap();
    record(
        &mut s,
        ("retry", &node),
        "dispatch",
        "prompt_dispatch",
        2,
        "",
        Value::Null,
    );
    let first_seq = s.events(Some("retry")).unwrap().last().unwrap().seq;
    record(
        &mut s,
        ("retry", &node),
        "full",
        "usage_update",
        2,
        "prompt_response",
        json!({"input_tokens":13,"output_tokens":2,"cache_read_tokens":4,"cache_write_tokens":0}),
    );
    let partial = json!({"input_tokens":null,"output_tokens":7,"cache_read_tokens":null,"cache_write_tokens":0});
    record(
        &mut s,
        ("retry", &node),
        "partial",
        "usage_update",
        2,
        "interrupted_prompt",
        partial.clone(),
    );
    record(
        &mut s,
        ("retry", &node),
        "partial-duplicate",
        "usage_update",
        2,
        "interrupted_prompt",
        partial,
    );
    let accepted = s.events(Some("retry")).unwrap().last().unwrap().clone();
    record(
        &mut s,
        ("retry", &node),
        "ignored",
        "usage_update",
        2,
        "tool_update",
        json!("not an authoritative usage report"),
    );
    let view = s.metering_view("retry").unwrap();
    assert_eq!(view.nodes.len(), 2);
    assert_eq!(view.nodes[0].attempt, 1);
    assert!(view.nodes[0].current_state.is_none());
    assert_eq!(view.nodes[0].totals.turns, 0);
    assert_eq!(view.nodes[1].attempt, 2);
    assert_eq!(view.nodes[1].current_state, Some(NodeStatus::Running));
    assert_eq!(view.nodes[1].totals.turns, 1);
    assert_eq!(view.turns.len(), 1);
    let t = &view.turns[0];
    assert_eq!(t.attempt, 2);
    assert_eq!(t.dispatch_seq, first_seq);
    assert_eq!(t.last_usage_seq, Some(accepted.seq));
    assert_eq!(t.known_usage.input_tokens, Some(13));
    assert!(!t.complete.input_tokens);
    assert_eq!(t.known_usage.output_tokens, Some(7));
    assert!(t.complete.output_tokens);
    assert_eq!(view.updated_at.as_deref(), Some(accepted.ts.as_str()));
    assert_eq!(
        view.through_seq,
        s.events(Some("retry")).unwrap().last().unwrap().seq
    );
    assert_eq!(view.logical_nodes[0].physical_occurrences, 1);
    assert_eq!(view.logical_nodes[0].persisted_attempts, 2);
    assert_eq!(view.logical_nodes[0].totals.turns, 1);
    assert_eq!(view.runtimes.len(), 1);
    assert_eq!(view.runtimes[0].totals.turns, 1);
    assert!(view.runtimes[0].runtime.configuration_fingerprint.is_some());
    assert_eq!(
        serialized(&view.flow_totals),
        serialized(&s.flow_metering("retry").unwrap())
    );
    let encoded = serde_json::to_string(&view).unwrap();
    assert!(!encoded.contains("PRIVATE_PERSISTED_INPUT"));
    assert!(!encoded.contains("PRIVATE_CONSUMER_PROMPT"));
}

#[test]
fn readonly_view_is_scoped_and_nested_reads_share_a_real_wal_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let def = agent(dir.path(), false, "not-executed");
    let mut writer = Store::open(&path).unwrap();
    writer
        .create_flow("selected", &def, &json!({}), dir.path())
        .unwrap();
    let node = writer.nodes("selected").unwrap()[0].id.clone();
    writer.start_node(&node, "private").unwrap();
    record(
        &mut writer,
        ("selected", &node),
        "initial-dispatch",
        "prompt_dispatch",
        1,
        "",
        Value::Null,
    );
    record(
        &mut writer,
        ("selected", &node),
        "initial-usage",
        "usage_update",
        1,
        "prompt_response",
        json!({"input_tokens":5}),
    );
    let selected_max = writer.events(Some("selected")).unwrap().last().unwrap().seq;
    writer
        .create_flow("unrelated", &def, &json!({}), dir.path())
        .unwrap();
    let foreign = writer.nodes("unrelated").unwrap()[0].id.clone();
    record(
        &mut writer,
        ("unrelated", &foreign),
        "foreign-dispatch",
        "prompt_dispatch",
        1,
        "",
        Value::Null,
    );
    let reader = Store::open_read_only(&path).unwrap();
    assert_eq!(
        reader.metering_view("selected").unwrap().through_seq,
        selected_max
    );
    reader
        .consistent_read(|snapshot| {
            let first = snapshot.metering_view("selected")?;
            record(
                &mut writer,
                ("selected", &node),
                "later-usage",
                "usage_update",
                1,
                "prompt_response",
                json!({"input_tokens":9}),
            );
            let second = snapshot.metering_view("selected")?;
            assert_eq!(serialized(&first), serialized(&second));
            Ok(())
        })
        .unwrap();
    let later = reader.metering_view("selected").unwrap();
    assert_eq!(later.flow_totals.input_tokens.known_sum, 9);
    assert!(later.through_seq > selected_max);
    assert_eq!(later.turns.len(), 1);
    assert!(later.turns.iter().all(|t| t.flow_instance_id == "selected"));
    assert!(reader.metering_view("missing").is_err());
    drop(reader);
    drop(writer);
    let bytes = std::fs::read(&path).unwrap();
    let reader = Store::open_read_only(&path).unwrap();
    let a = reader.metering_view("selected").unwrap();
    let b = reader.metering_view("selected").unwrap();
    assert_eq!(serialized(&a), serialized(&b));
    drop(reader);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[tokio::test]
async fn code_loop_rounds_are_real_occurrences_with_known_zero_model_usage() {
    let dir = tempfile::tempdir().unwrap();
    let def = load(
        dir.path(),
        json!({"acpflow_version":"1","flow":{"id":"consumer-loop","contract_version":"1"},"runtimes":{},
      "loop_region":{"id":"cycle","body":["nodes.assess"],"max_iterations":2,"exit_gate":"nodes.assess.output.structured.done == true","on_exhausted":"exhausted"},
      "nodes":[{"id":"assess","type":"code","input":{"source":"flow.input"},"code":"return {done: input.structured.n === 1, n: input.structured.n + 1};"}],
      "edges":[{"id":"enter","from":"start","to":"assess"},{"id":"done","from":"assess","to":"end"},{"id":"exhausted","from":"assess","to":"end"}]}),
    );
    let path = dir.path().join("state.db");
    let e = worker(Store::open(&path).unwrap());
    e.create(
        "rounds",
        &def,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("rounds").await.unwrap().status,
        FlowStatus::Succeeded
    );
    e.shutdown().await;
    let s = Store::open_read_only(&path).unwrap();
    let view = s.metering_view("rounds").unwrap();
    assert!(view.turns.is_empty());
    assert_eq!(view.nodes.len(), 2);
    assert_eq!(
        view.nodes
            .iter()
            .map(|n| n.iteration.unwrap())
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert!(
        view.nodes
            .iter()
            .all(|n| n.region_id.as_deref() == Some("cycle")
                && n.attempt == 1
                && n.node_type == "code"
                && n.totals.turns == 0)
    );
    assert_eq!(view.logical_nodes[0].physical_occurrences, 2);
    assert_eq!(view.logical_nodes[0].persisted_attempts, 2);
    assert!(view.logical_nodes[0].totals.input_tokens.complete);
    assert!(view.updated_at.is_none());
}

#[tokio::test]
async fn executed_empty_fanout_has_one_zero_group_but_pending_declaration_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let def = agent(dir.path(), true, "not-executed");
    let path = dir.path().join("state.db");
    let e = worker(Store::open(&path).unwrap());
    e.create(
        "empty",
        &def,
        &json!({"items":[]}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let before = Store::open_read_only(&path)
        .unwrap()
        .metering_view("empty")
        .unwrap();
    assert!(before.fan_out_groups.is_empty());
    assert_eq!(
        e.drive("empty").await.unwrap().status,
        FlowStatus::Succeeded
    );
    e.shutdown().await;
    let s = Store::open_read_only(&path).unwrap();
    let view = s.metering_view("empty").unwrap();
    assert_eq!(
        view.fan_out_groups.len(),
        1,
        "executed empty actual parent attempt must remain visible"
    );
    assert_eq!(view.fan_out_groups[0].totals.turns, 0);
    assert!(view.fan_out_groups[0].totals.input_tokens.complete);
    assert_eq!(view.flow_totals.turns, 0);
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn actual_fanout_turns_partition_once_across_all_disjoint_groups() {
    let dir = tempfile::tempdir().unwrap();
    let def = agent(dir.path(), true, env!("CARGO_BIN_EXE_acp-test-agent"));
    let path = dir.path().join("state.db");
    let e = worker(Store::open(&path).unwrap());
    e.create(
        "fan",
        &def,
        &json!({"items":[1,2,3]}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(e.drive("fan").await.unwrap().status, FlowStatus::Succeeded);
    e.shutdown().await;
    let s = Store::open_read_only(&path).unwrap();
    let view = s.metering_view("fan").unwrap();
    assert_eq!(view.flow_totals.turns, 3);
    assert_eq!(view.turns.len(), 3);
    assert_eq!(view.nodes.iter().map(|n| n.totals.turns).sum::<u64>(), 3);
    assert_eq!(
        view.logical_nodes
            .iter()
            .map(|n| n.totals.turns)
            .sum::<u64>(),
        3
    );
    assert_eq!(view.runtimes.iter().map(|n| n.totals.turns).sum::<u64>(), 3);
    assert_eq!(view.fan_out_groups.len(), 1);
    assert_eq!(view.fan_out_groups[0].totals.turns, 3);
    assert!(view.turns.iter().all(|t| {
        t.parent
            .as_ref()
            .is_some_and(|p| p.flow_instance_id == "fan" && p.attempt == 1)
    }));
    let keys = view
        .turns
        .iter()
        .map(|t| {
            (
                &t.flow_instance_id,
                &t.node_instance_id,
                t.attempt,
                &t.turn_id,
            )
        })
        .collect::<Vec<_>>();
    assert!(keys.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        serialized(&view.flow_totals),
        serialized(&s.flow_metering("fan").unwrap())
    );
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn retried_parent_keeps_old_child_turns_and_accepts_late_audit_only_usage() {
    let dir = tempfile::tempdir().unwrap();
    let initial = agent(dir.path(), true, env!("CARGO_BIN_EXE_acp-test-agent"));
    let mut document = serialized(&initial.definition);
    document["nodes"][0]["input"]["template"] = json!("TEST_DIE_ONCE {{item}}");
    let def = load(dir.path(), document);
    let path = dir.path().join("state.db");
    let e = worker(Store::open(&path).unwrap());
    e.create(
        "history",
        &def,
        &json!({"items":["one"]}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("history").await.unwrap().status,
        FlowStatus::Succeeded
    );
    e.shutdown().await;

    let mut s = Store::open(&path).unwrap();
    let before = s.metering_view("history").unwrap();
    assert_eq!(before.flow_totals.turns, 2);
    assert_eq!(
        before
            .fan_out_groups
            .iter()
            .map(|g| g.parent.attempt)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert!(before.fan_out_groups.iter().all(|g| g.totals.turns == 1));
    assert_eq!(before.logical_nodes[0].totals.turns, 2);
    assert_eq!(before.logical_nodes[0].physical_occurrences, 3);
    assert_eq!(before.logical_nodes[0].persisted_attempts, 4);
    let parent_nodes = before
        .nodes
        .iter()
        .filter(|n| n.flow_instance_id == "history")
        .collect::<Vec<_>>();
    assert_eq!(parent_nodes.len(), 2);
    assert!(parent_nodes[0].current_state.is_none());
    assert_eq!(parent_nodes[1].current_state, Some(NodeStatus::Succeeded));
    let old = before
        .turns
        .iter()
        .find(|t| t.parent.as_ref().is_some_and(|p| p.attempt == 1))
        .unwrap()
        .clone();
    assert_eq!(old.known_usage.input_tokens, None);
    assert_eq!(
        s.flow(&old.flow_instance_id).unwrap().status,
        FlowStatus::Failed
    );
    let envelope = serialized(&s.node(&old.node_instance_id).unwrap().output_envelope);
    let current_group = serialized(&before.fan_out_groups[1]);
    let input_before = before.flow_totals.input_tokens.known_sum;

    // A legitimate late public Store event fixture, not another Runtime turn.
    s.record(NewEvent {
        event_id: "late-child-usage".into(),
        flow_instance_id: old.flow_instance_id.clone(),
        node_instance_id: Some(old.node_instance_id.clone()),
        kind: "usage_update".into(),
        payload: json!({"attempt":old.attempt,"turn_id":old.turn_id,"source":"interrupted_prompt",
            "usage":{"input_tokens":17,"output_tokens":null,"cache_read_tokens":4,"cache_write_tokens":null}}),
    }).unwrap();
    let late = s
        .events(Some(&old.flow_instance_id))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(late.payload["_engine_audit_only"], true);
    let after = s.metering_view("history").unwrap();
    assert_eq!(after.flow_totals.turns, 2);
    assert_eq!(after.flow_totals.input_tokens.known_sum, input_before + 17);
    assert_eq!(after.fan_out_groups[0].totals.input_tokens.known_sum, 17);
    assert_eq!(serialized(&after.fan_out_groups[1]), current_group);
    assert_eq!(after.logical_nodes[0].totals.turns, 2);
    assert_eq!(after.updated_at.as_deref(), Some(late.ts.as_str()));
    assert_eq!(after.through_seq, late.seq);
    assert_eq!(s.flow("history").unwrap().status, FlowStatus::Succeeded);
    assert_eq!(
        serialized(&s.node(&old.node_instance_id).unwrap().output_envelope),
        envelope
    );
    assert_eq!(
        serialized(&after.flow_totals),
        serialized(&s.flow_metering("history").unwrap())
    );
}
