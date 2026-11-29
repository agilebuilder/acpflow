//! Regression checks for the private actual-dispatch population and totals.
use super::*;
use serde_json::{Value, json};

fn fact(kind: &str, flow: &str, attempt: u64, source: &str, usage: Value) -> Event {
    Event {
        seq: 0,
        event_id: String::new(),
        prev_hash: String::new(),
        hash: String::new(),
        content_hash: String::new(),
        ts: "0.000Z".into(),
        flow_instance_id: flow.into(),
        node_instance_id: Some("same_node".into()),
        kind: kind.into(),
        payload: json!({"attempt":attempt,"turn_id":"same_turn","source":source,"usage":usage}),
    }
}

#[test]
fn population_separates_flow_and_attempt_without_recounting_or_losing_partial_usage() {
    let partial = json!({"input_tokens":null,"output_tokens":5,
        "cache_read_tokens":null,"cache_write_tokens":0});
    let events = vec![
        fact(
            "usage_update",
            "alpha",
            1,
            "prompt_response",
            json!({"input_tokens":500}),
        ),
        fact("prompt_dispatch", "alpha", 1, "", Value::Null),
        fact(
            "usage_update",
            "alpha",
            1,
            "tool_update",
            json!("ignored malformed usage"),
        ),
        fact(
            "usage_update",
            "alpha",
            1,
            "prompt_response",
            json!({"input_tokens":11,
            "output_tokens":2,"cache_read_tokens":3,"cache_write_tokens":null}),
        ),
        fact("prompt_dispatch", "alpha", 1, "", Value::Null),
        fact(
            "usage_update",
            "alpha",
            1,
            "interrupted_prompt",
            partial.clone(),
        ),
        fact("usage_update", "alpha", 1, "interrupted_prompt", partial),
        fact("prompt_dispatch", "alpha", 2, "", Value::Null),
        fact(
            "usage_update",
            "alpha",
            2,
            "prompt_response",
            json!({"input_tokens":7,
            "output_tokens":1,"cache_read_tokens":0,"cache_write_tokens":0}),
        ),
        fact("prompt_dispatch", "beta", 1, "", Value::Null),
        fact(
            "usage_update",
            "alpha",
            3,
            "prompt_response",
            json!({"input_tokens":999}),
        ),
    ];
    let turns = actual_turns(events.clone().into_iter()).unwrap();
    assert_eq!(turns.len(), 3);
    for (flow, attempt) in [("alpha", 1), ("alpha", 2), ("beta", 1)] {
        assert!(turns.contains_key(&(
            flow.into(),
            "same_node".into(),
            attempt,
            "same_turn".into()
        )));
    }
    let first = &turns[&("alpha".into(), "same_node".into(), 1, "same_turn".into())];
    assert_eq!(first.0.input_tokens, Some(11));
    assert_eq!(first.1.input_tokens, None);
    assert_eq!(first.0.output_tokens, Some(5));
    assert_eq!(first.1.output_tokens, Some(5));

    let totals = aggregate(events.into_iter()).unwrap();
    assert_eq!(totals.turns, 3);
    for (component, sum, unknown) in [
        (&totals.input_tokens, 18, 2),
        (&totals.output_tokens, 6, 1),
        (&totals.cache_read_tokens, 3, 2),
        (&totals.cache_write_tokens, 0, 1),
    ] {
        assert_eq!(component.known_sum, sum);
        assert_eq!(component.unknown_turns, unknown);
        assert!(!component.complete);
        assert_eq!(component.source, "acp_reported_usage");
    }
}
