//! Independent v0.6 foundation checks; no scheduler/transaction claims.
use acpflow::{
    envelope::{Envelope, RawEnvelope, StopReason},
    failure::{FailureAction, FailurePolicy},
    schema::CompiledSchema,
    state::ErrorClass,
};
use serde_json::{Value, json};

fn legacy_value() -> Value {
    json!({
        "envelope_version":"1","node_id":"review","attempt":2,"reattempted":true,
        "text":"untrusted original partial text","stop_reason":"error",
        "structured":{"partial":"must not be copied"},"structured_provenance":null,
        "artifacts":[{"path":"old.txt","kind":"file_change","bytes":7}],
        "usage":{"input_tokens":7,"output_tokens":null,"cache_read_tokens":3,"cache_write_tokens":null},
        "events_ref":"eventlog://f/review/2","started_at":"start","finished_at":"finish"
    })
}

fn policy(value: Value) -> FailurePolicy {
    serde_json::from_value(value).unwrap()
}

#[test]
fn independent_legacy_raw_spelling_and_hash_survive_logical_reads() {
    let value = legacy_value();
    for raw in [
        serde_json::to_string_pretty(&value).unwrap(),
        format!(" \r\n{}\t", value),
    ] {
        let stored = RawEnvelope::parse(raw.clone()).unwrap();
        let hash = acpflow::event::digest(raw.as_bytes());
        for _ in 0..3 {
            assert_eq!(stored.logical_value().unwrap()["error_class"], Value::Null);
            assert!(stored.parsed().error_class.is_none());
            assert_eq!(stored.original_json().as_bytes(), raw.as_bytes());
            assert_eq!(stored.original_hash(), hash);
        }
        assert!(
            stored
                .parsed()
                .as_value()
                .unwrap()
                .get("error_class")
                .is_none()
        );
    }
}

#[test]
fn independent_explicit_null_and_class_read_without_raw_rewrite() {
    for class in [Value::Null, json!("transient"), json!("permanent")] {
        let mut value = legacy_value();
        value["error_class"] = class.clone();
        let raw = serde_json::to_string_pretty(&value).unwrap();
        let parsed = RawEnvelope::parse(raw.clone()).unwrap();
        assert_eq!(parsed.logical_value().unwrap()["error_class"], class);
        assert_eq!(parsed.original_json(), raw);
    }
}

#[test]
fn independent_new_writer_emits_explicit_nullable_class_only_when_invoked() {
    let envelope: Envelope = serde_json::from_value(legacy_value()).unwrap();
    assert!(envelope.as_value().unwrap().get("error_class").is_none());
    for class in [
        None,
        Some(ErrorClass::Transient),
        Some(ErrorClass::Permanent),
    ] {
        let written = RawEnvelope::for_m2_14(envelope.clone(), class).unwrap();
        let value: Value = serde_json::from_str(written.original_json()).unwrap();
        assert!(value.get("error_class").is_some());
        assert_eq!(written.parsed().error_class, class);
        assert_eq!(value["structured"], envelope.structured);
    }
    assert!(envelope.as_value().unwrap().get("error_class").is_none());
}

#[test]
fn independent_raw_codec_rejects_unsupported_or_malformed_fields() {
    for bad in [json!("future"), json!(1), json!({}), json!([]), json!(true)] {
        let mut value = legacy_value();
        value["error_class"] = bad;
        assert!(RawEnvelope::parse(value.to_string()).is_err());
    }
    for (field, bad) in [
        ("attempt", json!(0)),
        ("envelope_version", json!("2")),
        ("unknown", json!(true)),
    ] {
        let mut value = legacy_value();
        value[field] = bad;
        assert!(RawEnvelope::parse(value.to_string()).is_err());
    }
    let raw = legacy_value().to_string();
    let duplicated = raw.replacen(
        '{',
        "{\"error_class\":null,\"error_class\":\"permanent\",",
        1,
    );
    assert!(RawEnvelope::parse(duplicated).is_err());
    assert_eq!(StopReason::from_acp("code_error"), StopReason::Error);
}

#[test]
fn independent_class_override_sparse_policy_and_roundtrip() {
    let p = policy(json!({"route":"compensate","by_error_class":{
        "permanent":{"default_output":{"structured":{"ok":false}}}
    }}));
    assert!(
        matches!(p.select(ErrorClass::Transient), Some(FailureAction::Route(edge)) if edge == "compensate")
    );
    assert!(
        matches!(p.select(ErrorClass::Permanent), Some(FailureAction::DefaultOutput(output)) if output.structured == json!({"ok":false}))
    );
    let sparse = policy(json!({"by_error_class":{"transient":{"route":"recover"}}}));
    assert!(sparse.select(ErrorClass::Permanent).is_none());
    let encoded = serde_json::to_value(&p).unwrap();
    let again = policy(encoded.clone());
    assert_eq!(serde_json::to_value(again).unwrap(), encoded);
}

#[test]
fn independent_policy_rejects_ambiguous_unknown_and_duplicate_actions() {
    for bad in [
        json!({}),
        json!({"by_error_class":{}}),
        json!({"route":""}),
        json!({"route":"../outside"}),
        json!({"route":"ok","default_output":{"structured":null}}),
        json!({"route":"ok","extra":true}),
        json!({"by_error_class":{"future":{"route":"ok"}}}),
        json!({"by_error_class":{"permanent":{}}}),
        json!({"by_error_class":{"transient":{"route":"ok","default_output":{"structured":0}}}}),
        json!({"default_output":{"structured":0,"stop_reason":"end_turn"}}),
    ] {
        assert!(
            serde_json::from_value::<FailurePolicy>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    assert!(serde_json::from_str::<FailurePolicy>(r#"{"route":"a","route":"b"}"#).is_err());
    assert!(
        serde_json::from_str::<FailurePolicy>(
            r#"{"by_error_class":{"permanent":{"route":"a"},"permanent":{"route":"b"}}}"#
        )
        .is_err()
    );
}

#[test]
fn independent_static_schema_checks_every_action_and_exact_encoded_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let schema = CompiledSchema::inline(json!({"type":"integer","minimum":1}), dir.path()).unwrap();
    let valid = policy(json!({"default_output":{"structured":7}}));
    assert!(valid.validate_defaults(Some(&schema), 1).is_ok());
    assert!(valid.validate_defaults(Some(&schema), 0).is_err());
    let other_class_bad = policy(json!({"default_output":{"structured":7},"by_error_class":{
        "permanent":{"default_output":{"structured":0}}
    }}));
    assert!(
        other_class_bad
            .validate_defaults(Some(&schema), 1024)
            .is_err()
    );
    let default_bad = policy(
        json!({"default_output":{"structured":null},"by_error_class":{
            "permanent":{"default_output":{"structured":7}}
        }}),
    );
    assert!(default_bad.validate_defaults(Some(&schema), 1024).is_err());
    let literal = policy(json!({"default_output":{"structured":"{{secrets.TOKEN}}"}}));
    assert!(literal.validate_defaults(None, 100).is_ok());
    let original = RawEnvelope::parse(legacy_value().to_string()).unwrap();
    let output = literal
        .select(ErrorClass::Permanent)
        .unwrap()
        .degraded_envelope(
            &original,
            ErrorClass::Permanent,
            false,
            "eventlog://f/default".into(),
        )
        .unwrap();
    assert_eq!(output.parsed().structured, json!("{{secrets.TOKEN}}"));
}

#[test]
fn independent_code_fallback_marks_and_zero_usage_without_touching_original() {
    let raw = serde_json::to_string_pretty(&legacy_value()).unwrap();
    let original = RawEnvelope::parse(raw.clone()).unwrap();
    let before_hash = original.original_hash();
    let p = policy(json!({"default_output":{"structured":{"ok":false}}}));
    let fallback = p
        .select(ErrorClass::Transient)
        .unwrap()
        .degraded_envelope(
            &original,
            ErrorClass::Transient,
            true,
            "eventlog://f/resolved".into(),
        )
        .unwrap();
    let output = fallback.logical_value().unwrap();
    assert_eq!(output["stop_reason"], "code_error");
    assert_eq!(output["error_class"], "permanent");
    assert_eq!(output["structured_provenance"], "degraded");
    assert_eq!(
        output["usage"],
        json!({"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0})
    );
    assert_eq!(output["text"], "");
    assert_eq!(output["artifacts"], json!([]));
    for field in [
        "node_id",
        "attempt",
        "reattempted",
        "started_at",
        "finished_at",
    ] {
        assert_eq!(output[field], legacy_value()[field]);
    }
    assert_eq!(output["events_ref"], "eventlog://f/resolved");
    assert_eq!(output["structured"], json!({"ok":false}));
    assert_eq!(original.original_json(), raw);
    assert_eq!(original.original_hash(), before_hash);
}

#[test]
fn independent_agent_fallback_keeps_actual_usage_unknowns_and_class() {
    let original = RawEnvelope::parse(legacy_value().to_string()).unwrap();
    let p = policy(json!({"default_output":{"structured":null}}));
    let fallback = p
        .select(ErrorClass::Transient)
        .unwrap()
        .degraded_envelope(
            &original,
            ErrorClass::Transient,
            false,
            "eventlog://f/resolved".into(),
        )
        .unwrap();
    assert_eq!(fallback.parsed().stop_reason, StopReason::Error);
    assert_eq!(fallback.parsed().error_class, Some(ErrorClass::Transient));
    assert_eq!(fallback.parsed().usage, original.parsed().usage);
    assert!(fallback.parsed().usage.output_tokens.is_none());
}

#[test]
fn independent_route_action_never_fabricates_a_default_envelope() {
    let p = policy(json!({"route":"compensate"}));
    let original = RawEnvelope::parse(legacy_value().to_string()).unwrap();
    assert!(
        p.select(ErrorClass::Permanent)
            .unwrap()
            .degraded_envelope(
                &original,
                ErrorClass::Permanent,
                true,
                "eventlog://f/resolved".into()
            )
            .is_err()
    );
}

#[test]
fn independent_stored_output_null_insertion_cannot_reuse_legacy_output_hash() {
    use acpflow::{definition::LoadedDefinition, recovery, store::Store};
    let dir = tempfile::tempdir().unwrap();
    let definition_path = dir.path().join("flow.json");
    let document = json!({
        "acpflow_version":"1","flow":{"id":"raw-test","contract_version":"1"},
        "runtimes":{"unused":{"command":"independent-never-spawned"}},
        "nodes":[{"id":"review","type":"agent","runtime":"unused",
            "input":{"template":"constant"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"begin","from":"start","to":"review"},
            {"id":"done","from":"review","to":"end"}]
    });
    std::fs::write(&definition_path, document.to_string()).unwrap();
    let definition = LoadedDefinition::load(&definition_path).unwrap();
    let db = dir.path().join("store.db");
    // Construct an actual schema007 layout and independently authored legacy
    // pending records. New create_flow intentionally must not produce this wire.
    let connection = rusqlite::Connection::open(&db).unwrap();
    for migration in [
        include_str!("../migrations/001_initial.sql"),
        include_str!("../migrations/002_progress.sql"),
        include_str!("../migrations/003_m2_core.sql"),
        include_str!("../migrations/004_code.sql"),
        include_str!("../migrations/005_code_episodes.sql"),
        include_str!("../migrations/006_fan_out.sql"),
        include_str!("../migrations/007_loop_region.sql"),
    ] {
        connection.execute_batch(migration).unwrap();
    }
    let mut legacy_frozen = definition.freeze();
    legacy_frozen.engine_semantics = None;
    let frozen = acpflow::event::encode(&legacy_frozen).unwrap();
    assert!(
        serde_json::from_str::<Value>(&frozen)
            .unwrap()
            .get("engine_semantics")
            .is_none()
    );
    let flow = "raw-tamper";
    let workspace = dir.path().to_str().unwrap();
    let node_id = "raw-tamper:review";
    let payload = json!({
        "def_version":definition.def_version,"input_hash":acpflow::event::digest(b"{}"),
        "snapshot_hash":acpflow::event::digest(frozen.as_bytes()),"entry":"review",
        "workspace_hash":acpflow::event::digest(workspace.as_bytes())
    });
    let new = acpflow::event::NewEvent {
        event_id: "raw-tamper:start".into(),
        flow_instance_id: flow.into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: payload.clone(),
    };
    let mut start = acpflow::event::Event {
        seq: 1,
        event_id: new.event_id.clone(),
        prev_hash: acpflow::event::GENESIS.into(),
        hash: String::new(),
        content_hash: new.content_hash().unwrap(),
        ts: "2026-11-18T00:00:00Z".into(),
        flow_instance_id: flow.into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload,
    };
    start.hash = start.calculate_hash().unwrap();
    connection
        .execute(
            "INSERT INTO flow_instances VALUES(?1,?2,?3,'1',?4,'{}',?5,'running',?6,?7,?7,1,?8)",
            rusqlite::params![
                flow,
                "raw-test",
                definition.def_version,
                frozen,
                workspace,
                acpflow::event::encode(&json!([node_id])).unwrap(),
                start.ts,
                start.hash
            ],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO event_log VALUES(1,?1,?2,?3,?4,?5,?6,NULL,'Start',?7)",
            rusqlite::params![
                start.event_id,
                start.prev_hash,
                start.hash,
                start.content_hash,
                start.ts,
                flow,
                acpflow::event::encode(&start.payload).unwrap()
            ],
        )
        .unwrap();
    connection.execute(
        "INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,last_event_seq) VALUES(?1,?2,'review',1,'pending',1)",
        rusqlite::params![node_id, flow],
    ).unwrap();
    connection
        .execute(
            "INSERT INTO outbox(consumer_id,event_id,seq) VALUES('local',?1,1)",
            [&start.event_id],
        )
        .unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
    drop(connection);
    let mut store = Store::open(&db).unwrap();
    assert!(
        store
            .flow(flow)
            .unwrap()
            .definition
            .engine_semantics
            .is_none()
    );
    assert_eq!(store.events(Some(flow)).unwrap()[0].hash, start.hash);
    assert!(
        recovery::scan(&store).is_ok(),
        "legacy pending fixture must validate after migration"
    );
    let node = store.nodes("raw-tamper").unwrap().remove(0);
    store.start_node(&node.id, "{}").unwrap();
    let mut value = legacy_value();
    value["attempt"] = json!(1);
    value["reattempted"] = json!(false);
    value["stop_reason"] = json!("end_turn");
    value["events_ref"] = json!("eventlog://raw-tamper/review/1");
    let envelope: Envelope = serde_json::from_value(value).unwrap();
    store.complete_node(&node.id, &envelope).unwrap();
    assert!(
        recovery::scan(&store).is_ok(),
        "untampered baseline must validate"
    );
    drop(store);
    let connection = rusqlite::Connection::open(&db).unwrap();
    let original: String = connection
        .query_row(
            "SELECT output_envelope FROM node_instances WHERE id=?1",
            [&node.id],
            |r| r.get(0),
        )
        .unwrap();
    let mut tampered: Value = serde_json::from_str(&original).unwrap();
    assert!(tampered.get("error_class").is_none());
    tampered["error_class"] = Value::Null;
    let tampered = acpflow::event::encode(&tampered).unwrap();
    assert_ne!(
        acpflow::event::digest(original.as_bytes()),
        acpflow::event::digest(tampered.as_bytes())
    );
    connection
        .execute(
            "UPDATE node_instances SET output_envelope=?2 WHERE id=?1",
            rusqlite::params![node.id, tampered],
        )
        .unwrap();
    drop(connection);
    match Store::open_read_only(&db) {
        Err(acpflow::Error::Corrupt) => {}
        Ok(store) => assert!(matches!(
            recovery::scan(&store),
            Err(acpflow::Error::Corrupt)
        )),
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}
