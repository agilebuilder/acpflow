use acpflow::{
    Error,
    definition::LoadedDefinition,
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    event::{self, NewEvent},
    recovery,
    store::Store,
};
use serde_json::json;
use std::path::Path;

fn definition(dir: &Path) -> LoadedDefinition {
    let file = dir.join("flow.yaml");
    std::fs::write(
        &file,
        r#"acpflow_version: "1"
flow:
  id: redaction
  contract_version: "1"
  input_schema:
    type: object
    properties:
      password: { type: string, const: A }
      api_key: { type: string, default: "Bearer schema-placeholder" }
    required: [password]
runtimes:
  test: { command: unused }
nodes:
  - id: check
    type: agent
    runtime: test
    input: { template: "constant" }
    output_contract: { structured: none }
  - id: sk-routing123
    type: gate
    input: { source: nodes.check.output }
    default_edge: finish
edges:
  - { id: start, from: start, to: check }
  - { id: next, from: check, to: sk-routing123 }
  - { id: finish, from: sk-routing123, to: end }
"#,
    )
    .unwrap();
    LoadedDefinition::load(&file).unwrap()
}

#[test]
fn unknown_patterns_cover_nested_metadata_and_escaped_assignments() {
    let sample = json!({
        "metadata": [
            "prefix bEaReR abc.123+/= suffix",
            r#"api-key = "quoted\"credential with spaces"; next=public"#,
            "refresh_token: 'private value'; next=public",
            format!("-----BEGIN {}-----\nnot-a-real-key\n-----END {}-----", "OPENSSH PRIVATE KEY", "OPENSSH PRIVATE KEY"),
            format!("prefix sk-{} suffix", "q".repeat(24)),
        ],
        "rawInput": {"public": "still entirely opaque"},
        "counter": 42,
    });
    let original = sample.clone();
    let result = event::redact(&sample, &[]);
    assert_eq!(result["metadata"][0], "prefix bEaReR [REDACTED] suffix");
    assert_eq!(result["metadata"][1], "api-key = [REDACTED]; next=public");
    assert_eq!(
        result["metadata"][2],
        "refresh_token: [REDACTED]; next=public"
    );
    assert_eq!(result["metadata"][3], "[REDACTED]");
    assert_eq!(result["metadata"][4], "prefix [REDACTED] suffix");
    assert_eq!(result["rawInput"], "[REDACTED]");
    assert_eq!(result["counter"], 42);
    assert_eq!(sample, original);
}

#[test]
fn short_known_values_cannot_destroy_pattern_headers_or_rewrite_masks() {
    let pem = format!(
        "-----BEGIN {}-----\nnot-a-real-key\n-----END {}-----",
        "PRIVATE KEY", "PRIVATE KEY"
    );
    let result = event::redact(&json!({"description": pem}), &["A".into()]);
    assert_eq!(result["description"], "[REDACTED]");
    let mixed = "secret=sample; prefix known entire suffix";
    let result = event::redact(
        &json!({"description": mixed}),
        &["prefix known entire suffix".into(), "sample; prefix".into()],
    );
    assert_eq!(result["description"], "secret=[REDACTED]");
    assert_eq!(
        event::redact(&json!("public café 数据"), &[]),
        json!("public café 数据")
    );
}

#[test]
fn raw_fingerprint_conflicts_even_when_pattern_redactions_are_identical() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut store = Store::open(&path).unwrap();
    store
        .create_flow(
            "flow",
            &definition(dir.path()),
            &json!({"password":"A"}),
            dir.path(),
        )
        .unwrap();
    let mut raw = NewEvent {
        event_id: "observed".into(),
        flow_instance_id: "flow".into(),
        node_instance_id: None,
        kind: "session_update".into(),
        payload: json!({"label":"Bearer first-placeholder"}),
    };
    let before = raw.payload.clone();
    let first_hash = raw.content_hash().unwrap();
    assert!(store.record(raw.clone()).unwrap().inserted);
    assert!(!store.record(raw.clone()).unwrap().inserted);
    assert_eq!(raw.payload, before);
    let first = store.events(None).unwrap().pop().unwrap();
    assert_eq!(first.content_hash, first_hash);
    assert_eq!(first.payload["label"], "Bearer [REDACTED]");
    raw.payload["label"] = json!("Bearer second-placeholder");
    assert_ne!(raw.content_hash().unwrap(), first_hash);
    assert!(matches!(store.record(raw), Err(Error::Conflict)));
    let delivery = store.outbox_claim("local", 10).unwrap();
    assert!(
        delivery
            .iter()
            .any(|d| d.event.event_id == "observed" && d.event.payload == first.payload)
    );
    store.verify_chain().unwrap();
    drop(store);
    Store::open(&path).unwrap().verify_chain().unwrap();
}

#[test]
fn precise_control_fields_and_protected_schema_survive_patterns_and_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let loaded = definition(dir.path());
    let original = serde_json::to_value(loaded.freeze()).unwrap();
    let mut store = Store::open(&path).unwrap();
    store
        .create_flow("flow", &loaded, &json!({"password":"A"}), dir.path())
        .unwrap();
    store
        .start_node("flow:check", "Bearer protected-input")
        .unwrap();
    let output = Envelope::normalize(
        EnvelopeMeta {
            node_id: "check".into(),
            attempt: 1,
            events_ref: "outbox://test".into(),
            started_at: "start".into(),
            finished_at: "finish".into(),
        },
        "Bearer protected-output".into(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap();
    store.complete_node("flow:check", &output).unwrap();
    store
        .advance(
            "flow:check",
            "sk-routing123",
            json!({"hint":"sk-routing123", "schema":{"description":"Bearer untrusted-metadata"}}),
        )
        .unwrap();
    let edge = store.events(None).unwrap().pop().unwrap();
    assert_eq!(edge.payload["to"], "sk-routing123");
    assert_eq!(edge.payload["decision"]["hint"], "[REDACTED]");
    assert_eq!(
        edge.payload["decision"]["schema"]["description"],
        "Bearer [REDACTED]"
    );
    let start = &store.events(None).unwrap()[0];
    assert!(start.payload.get("definition").is_none());
    assert_eq!(start.payload["def_version"], loaded.def_version);
    assert_eq!(
        serde_json::to_value(store.flow("flow").unwrap().definition).unwrap(),
        original
    );
    drop(store);
    let store = Store::open(&path).unwrap();
    recovery::scan(&store).unwrap();
    assert_eq!(
        store
            .node("flow:check")
            .unwrap()
            .output_envelope
            .unwrap()
            .text,
        "Bearer protected-output"
    );
    LoadedDefinition::from_frozen(store.flow("flow").unwrap().definition)
        .unwrap()
        .validate_input(&json!({"password":"A"}))
        .unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    let mut statement = sql.prepare("PRAGMA table_info(event_log)").unwrap();
    let columns: Vec<String> = statement
        .query_map([], |r| r.get(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(columns.iter().any(|c| c == "content_hash"));
    assert!(!columns.iter().any(|c| c == "source_hash"));
}
