//! Public-consumer metering authority checks. Fixtures use only temporary files.
use acpflow::{
    definition::LoadedDefinition,
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    event::{self, NewEvent},
    state::ErrorClass,
    store::Store,
};
use serde_json::{Value, json};
use std::path::Path;

fn definition(root: &Path, variant: &str) -> LoadedDefinition {
    let yaml = json!({"acpflow_version":"1","flow":{"id":format!("consumer-{variant}"),"contract_version":"1"},
        "runtimes":{"local":{"command":"unexecuted-command-sentinel","args":["unexecuted-argument-sentinel"]}},
        "nodes":[{"id":"first","type":"agent","runtime":"local","input":{"template":"unexported-prompt-sentinel"},
          "output_contract":{"structured":"none"},"limits":{"retry":{"max_attempts":3,"backoff":"exponential"}}},
          {"id":"later","type":"agent","runtime":"local","input":{"template":"another-unexported-prompt"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"begin","from":"start","to":"first"},{"id":"next","from":"first","to":"later"},{"id":"finish","from":"later","to":"end"}]});
    let path = root.join(format!("{variant}.json"));
    std::fs::write(&path, yaml.to_string()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
fn start(root: &Path, id: &str) -> (Store, LoadedDefinition, String) {
    let loaded = definition(root, id);
    let mut store = Store::open(&root.join("state.db")).unwrap();
    store
        .create_flow(
            id,
            &loaded,
            &json!({"normal":"unexported-flow-input"}),
            root,
        )
        .unwrap();
    let node = store.nodes(id).unwrap().pop().unwrap().id;
    store.start_node(&node, "unexported-node-input").unwrap();
    store
        .set_session(&node, "unexported-resume-token", 1)
        .unwrap();
    (store, loaded, node)
}
fn record(store: &mut Store, flow: &str, node: &str, id: &str, kind: &str, payload: Value) {
    store
        .record(NewEvent {
            event_id: id.into(),
            flow_instance_id: flow.into(),
            node_instance_id: Some(node.into()),
            kind: kind.into(),
            payload,
        })
        .unwrap();
}
fn dispatch(store: &mut Store, flow: &str, node: &str, id: &str, turn: &str, attempt: u32) {
    record(
        store,
        flow,
        node,
        id,
        "prompt_dispatch",
        json!({"attempt":attempt,"turn_id":turn}),
    );
}
fn usage(
    store: &mut Store,
    flow: &str,
    node: &str,
    id: &str,
    turn_attempt: (&str, u32),
    source: &str,
    n: Value,
) {
    let (turn, attempt) = turn_attempt;
    record(
        store,
        flow,
        node,
        id,
        "usage_update",
        json!({"attempt":attempt,"turn_id":turn,"source":source,"usage":n}),
    );
}
fn serialized(store: &Store, flow: &str) -> Value {
    serde_json::to_value(store.metering_view(flow).unwrap()).unwrap()
}

#[test]
fn metadata_only_view_preserves_source_and_resolves_actual_identity_without_forecasting() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, loaded, node) = start(dir.path(), "root");
    dispatch(&mut s, "root", &node, "dispatch-one", "opaque-turn", 1);
    usage(
        &mut s,
        "root",
        &node,
        "usage-one",
        ("opaque-turn", 1),
        "prompt_response",
        json!({"input_tokens":7,"output_tokens":2,"cache_read_tokens":null,"cache_write_tokens":0}),
    );
    usage(
        &mut s,
        "root",
        &node,
        "usage-final-partial",
        ("opaque-turn", 1),
        "prompt_response",
        json!({"input_tokens":null,"output_tokens":3,"cache_read_tokens":null,"cache_write_tokens":null}),
    );
    record(
        &mut s,
        "root",
        &node,
        "progress-sensitive",
        "session_update",
        json!({"text":"unexported-progress-sentinel"}),
    );
    let before = event::encode(&(
        s.events(None).unwrap(),
        s.flow("root").unwrap().definition,
        s.nodes("root").unwrap(),
    ))
    .unwrap();
    let view = serialized(&s, "root");
    assert_eq!(view["read_schema_version"], 1);
    assert_eq!(view["root_flow_instance_id"], "root");
    assert_eq!(view["flow_totals"]["input_tokens"]["known_sum"], 7);
    assert_eq!(view["flow_totals"]["turns"], 1);
    assert_eq!(view["flow_totals"]["input_tokens"]["complete"], false);
    assert_eq!(view["flow_totals"]["input_tokens"]["unknown_turns"], 1);
    assert_eq!(view["turns"][0]["known_usage"]["input_tokens"], 7);
    assert_eq!(view["turns"][0]["complete"]["input_tokens"], false);
    assert!(s.metering_view("absent-root").is_err());

    assert_eq!(view["nodes"][0]["node_instance_id"], node);
    assert_eq!(view["nodes"][0]["node_id"], "first");
    let later = view["logical_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"] == "later")
        .unwrap();
    assert_eq!(later["instantiated"], false);
    assert_eq!(later["physical_occurrences"], 0);
    assert_eq!(later["persisted_attempts"], 0);
    assert_eq!(
        view["turns"][0]["runtime"]["definition_version"],
        loaded.def_version
    );
    assert_eq!(view["turns"][0]["parent"], Value::Null);
    let raw = view.to_string();
    for sentinel in [
        "unexecuted-command-sentinel",
        "unexecuted-argument-sentinel",
        "unexported-prompt-sentinel",
        "unexported-flow-input",
        "unexported-node-input",
        "unexported-resume-token",
        "unexported-progress-sentinel",
    ] {
        assert!(
            !raw.contains(sentinel),
            "unexpected sensitive metadata: {sentinel}"
        );
    }
    for field in [
        "content_hash",
        "prev_hash",
        "resume_token",
        "input_snapshot",
        "output_envelope",
        "agent_vm_profiles",
        "secret_bindings",
    ] {
        assert!(
            !raw.contains(&format!("\"{field}\"")),
            "unexpected raw field: {field}"
        );
    }
    assert_eq!(
        event::encode(&(
            s.events(None).unwrap(),
            s.flow("root").unwrap().definition,
            s.nodes("root").unwrap()
        ))
        .unwrap(),
        before
    );
}

#[test]
fn watermark_is_scope_local_and_update_time_uses_only_accepted_metering_events() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, loaded, node) = start(dir.path(), "root");
    let initial = serialized(&s, "root");
    assert_eq!(initial["updated_at"], Value::Null);
    dispatch(&mut s, "root", &node, "d-first", "one", 1);
    let first = s.events(Some("root")).unwrap().pop().unwrap();
    usage(
        &mut s,
        "root",
        &node,
        "u-accepted",
        ("one", 1),
        "prompt_response",
        json!({"input_tokens":11,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null}),
    );
    let accepted = s.events(Some("root")).unwrap().pop().unwrap();
    usage(
        &mut s,
        "root",
        &node,
        "u-unannounced",
        ("never-dispatched", 1),
        "prompt_response",
        json!({"input_tokens":9000}),
    );
    usage(
        &mut s,
        "root",
        &node,
        "u-delta",
        ("one", 1),
        "unapproved-delta",
        json!({"input_tokens":9000}),
    );
    let root_end = s.events(Some("root")).unwrap().pop().unwrap();
    s.create_flow("unrelated", &loaded, &json!({}), dir.path())
        .unwrap();
    let view = serialized(&s, "root");
    assert_eq!(view["through_seq"], root_end.seq);
    assert_eq!(view["updated_at"], accepted.ts);
    assert_eq!(view["turns"][0]["dispatch_seq"], first.seq);
    assert_eq!(view["turns"][0]["dispatch_at"], first.ts);
    assert_eq!(view["turns"][0]["last_usage_seq"], accepted.seq);
    assert_eq!(view["flow_totals"]["input_tokens"]["known_sum"], 11);
    assert_eq!(view["flow_totals"]["turns"], 1);
    dispatch(&mut s, "root", &node, "d-repeat", "one", 1);
    let repeated = s.events(Some("root")).unwrap().pop().unwrap();
    let again = serialized(&s, "root");
    assert_eq!(again["updated_at"], repeated.ts);
    assert_eq!(again["turns"][0]["dispatch_seq"], first.seq);
    assert_eq!(again["flow_totals"]["turns"], 1);
    assert_eq!(again["flow_totals"]["input_tokens"]["known_sum"], 11);
}

#[test]
fn historical_attempt_status_is_unknown_and_final_envelope_is_not_usage_authority() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, _, node) = start(dir.path(), "retry-root");
    dispatch(&mut s, "retry-root", &node, "old-dispatch", "one", 1);
    usage(
        &mut s,
        "retry-root",
        &node,
        "old-usage",
        ("one", 1),
        "prompt_response",
        json!({"input_tokens":5,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null}),
    );
    s.fail_node(&node, ErrorClass::Transient, "test_retry")
        .unwrap();
    s.retry_node(&node, 3).unwrap();
    s.start_node(&node, "unexported-node-input").unwrap();
    let view = serialized(&s, "retry-root");
    let rows = view["nodes"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["attempt"], 1);
    assert_eq!(rows[0]["current_state"], Value::Null);
    assert_eq!(rows[1]["attempt"], 2);
    assert_eq!(rows[1]["current_state"], "running");
    assert_eq!(rows[1]["totals"]["turns"], 0);
    let current = s.node(&node).unwrap();
    let envelope = Envelope::normalize(
        EnvelopeMeta {
            node_id: "first".into(),
            attempt: 2,
            events_ref: "eventlog://unused".into(),
            started_at: current.started_at.unwrap(),
            finished_at: event::timestamp(),
        },
        "unexported-output-sentinel".into(),
        StopReason::EndTurn,
        Usage {
            input_tokens: Some(999999),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    s.complete_node(&node, &envelope).unwrap();
    let after = serialized(&s, "retry-root");
    assert_eq!(after["flow_totals"]["input_tokens"]["known_sum"], 5);
    assert_eq!(after["flow_totals"]["turns"], 1);
    assert!(!after.to_string().contains("unexported-output-sentinel"));
}

#[test]
fn malformed_usage_and_checked_total_overflow_refuse_instead_of_omitting_turns() {
    for malformed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, node) = start(dir.path(), "reject-root");
        dispatch(&mut s, "reject-root", &node, "d1", "one", 1);
        let amount = if malformed {
            json!(-1)
        } else {
            json!(u64::MAX)
        };
        usage(
            &mut s,
            "reject-root",
            &node,
            "u1",
            ("one", 1),
            "prompt_response",
            json!({"input_tokens":amount,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null}),
        );
        if !malformed {
            dispatch(&mut s, "reject-root", &node, "d2", "two", 1);
            usage(
                &mut s,
                "reject-root",
                &node,
                "u2",
                ("two", 1),
                "prompt_response",
                json!({"input_tokens":1,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null}),
            );
        }
        let before = event::encode(&s.events(None).unwrap()).unwrap();
        assert!(s.metering_view("reject-root").is_err());
        assert_eq!(event::encode(&s.events(None).unwrap()).unwrap(), before);
    }
}

#[test]
fn a_zero_actual_turn_attempt_is_not_a_real_historical_occurrence() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, _, node) = start(dir.path(), "invalid-attempt");
    dispatch(
        &mut s,
        "invalid-attempt",
        &node,
        "invalid-attempt-dispatch",
        "one",
        0,
    );
    let before = event::encode(&s.events(None).unwrap()).unwrap();
    assert!(
        s.metering_view("invalid-attempt").is_err(),
        "attempt zero cannot resolve to an actual positive occurrence/attempt"
    );
    assert_eq!(event::encode(&s.events(None).unwrap()).unwrap(), before);
}

#[test]
fn equal_public_totals_retain_distinct_actual_turn_distributions_for_rounding() {
    let mut snapshots = Vec::new();
    let mut distributions = Vec::new();
    for (name, counts) in [("split", [1u64, 1]), ("joined", [0u64, 2])] {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _, node) = start(dir.path(), name);
        for (index, count) in counts.into_iter().enumerate() {
            let turn = format!("turn-{index}");
            dispatch(
                &mut store,
                name,
                &node,
                &format!("dispatch-{index}"),
                &turn,
                1,
            );
            usage(
                &mut store,
                name,
                &node,
                &format!("usage-{index}"),
                (&turn, 1),
                "prompt_response",
                json!({"input_tokens":count,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0}),
            );
        }
        let view = serialized(&store, name);
        snapshots.push(view["flow_totals"].clone());
        distributions.push(
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|turn| turn["known_usage"]["input_tokens"].as_u64().unwrap())
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(
        snapshots[0], snapshots[1],
        "old aggregate information alone cannot distinguish these runs"
    );
    assert_eq!(
        distributions,
        vec![vec![1, 1], vec![0, 2]],
        "public actual-turn view preserves the missing information"
    );
    // Half a nano-unit per token, rounded half-up per actual turn, without floats.
    let rounded: Vec<u64> = distributions
        .iter()
        .map(|turns| turns.iter().map(|n| n / 2 + n % 2).sum())
        .collect();
    assert_eq!(rounded, vec![2, 1]);
    assert_ne!(
        rounded[0], rounded[1],
        "rounding aggregate totals cannot replace per-turn rounding"
    );
}
