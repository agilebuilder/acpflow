use acpflow::{
    envelope::{Envelope, EnvelopeMeta, RawEnvelope, StopReason, Usage},
    failure::{FailureAction, FailurePolicy},
    schema::CompiledSchema,
    state::ErrorClass,
};
use serde_json::json;

fn old_failure() -> String {
    let mut envelope = Envelope::normalize(
        EnvelopeMeta {
            node_id: "compute".into(),
            attempt: 2,
            events_ref: "eventlog://run/compute".into(),
            started_at: "original-start".into(),
            finished_at: "original-finish".into(),
        },
        "never copy this error body".into(),
        StopReason::Error,
        Usage::default(),
        None,
    )
    .unwrap();
    envelope.structured = json!({"partial": "not a fallback"});
    format!(" \n{}\n ", serde_json::to_string_pretty(&envelope).unwrap())
}

#[test]
fn old_wire_stays_byte_exact_and_new_logic_reads_null() {
    let raw = old_failure();
    assert!(!raw.contains("error_class"));
    let stored = RawEnvelope::parse(raw.clone()).unwrap();
    let hash = acpflow::event::digest(raw.as_bytes());
    assert_eq!(stored.original_json(), raw);
    assert_eq!(stored.original_hash(), hash);
    assert_eq!(stored.logical_value().unwrap()["error_class"], json!(null));
    assert_eq!(stored.original_json(), raw);
    let modern = RawEnvelope::for_m2_14(stored.parsed().clone(), None).unwrap();
    assert!(modern.original_json().contains("\"error_class\":null"));
    assert_eq!(
        serde_json::to_value(stored.parsed())
            .unwrap()
            .get("error_class"),
        None
    );
}

#[test]
fn class_match_precedes_default_and_round_trip_preserves_selection() {
    let policy: FailurePolicy = serde_json::from_value(json!({
        "route":"compensate",
        "by_error_class":{"permanent":{"default_output":{"structured":{"ok":false}}}}
    }))
    .unwrap();
    assert!(
        matches!(policy.select(ErrorClass::Transient), Some(FailureAction::Route(e)) if e=="compensate")
    );
    assert!(matches!(
        policy.select(ErrorClass::Permanent),
        Some(FailureAction::DefaultOutput(_))
    ));
    let restored: FailurePolicy =
        serde_json::from_str(&serde_json::to_string(&policy).unwrap()).unwrap();
    assert!(matches!(
        restored.select(ErrorClass::Transient),
        Some(FailureAction::Route(_))
    ));
    let no_default: FailurePolicy =
        serde_json::from_value(json!({"by_error_class":{"permanent":{"route":"fatal"}}})).unwrap();
    assert!(no_default.select(ErrorClass::Transient).is_none());
}

#[test]
fn invalid_or_ambiguous_handlers_fail_closed() {
    for invalid in [
        json!({}),
        json!({"route":"x","default_output":{"structured":{}}}),
        json!({"route":"x","extra":true}),
        json!({"route":"bad.edge"}),
        json!({"by_error_class":{"unknown":{"route":"x"}}}),
        json!({"by_error_class":{"permanent":{}}}),
        json!({"by_error_class":{"permanent":{"route":"x","default_output":{"structured":{}}}}}),
        json!({"default_output":{"structured":{},"text":"forged"}}),
    ] {
        assert!(serde_json::from_value::<FailurePolicy>(invalid).is_err());
    }
    assert!(
        serde_json::from_str::<FailurePolicy>(
            r#"{"by_error_class":{"permanent":{"route":"a"},"permanent":{"route":"b"}}}"#
        )
        .is_err()
    );
}

#[test]
fn code_fallback_uses_three_marks_and_preserves_raw_failure() {
    let original = RawEnvelope::parse(old_failure()).unwrap();
    let old_hash = original.original_hash();
    let action: FailureAction =
        serde_json::from_value(json!({"default_output":{"structured":{"ok":false}}})).unwrap();
    let effective = action
        .degraded_envelope(
            &original,
            ErrorClass::Transient,
            true,
            "eventlog://resolution".into(),
        )
        .unwrap();
    let e = effective.parsed();
    assert_eq!(e.stop_reason, StopReason::CodeError);
    assert_eq!(e.error_class, Some(ErrorClass::Permanent));
    assert_eq!(e.structured_provenance.as_deref(), Some("degraded"));
    assert_eq!(e.node_id, original.parsed().node_id);
    assert_eq!(e.attempt, 2);
    assert_eq!(e.started_at, "original-start");
    assert_eq!(e.finished_at, "original-finish");
    assert!(e.text.is_empty() && e.artifacts.is_empty());
    assert_eq!(
        e.usage,
        Usage {
            input_tokens: Some(0),
            output_tokens: Some(0),
            cache_read_tokens: Some(0),
            cache_write_tokens: Some(0),
        }
    );
    assert_eq!(original.original_hash(), old_hash);
    assert_eq!(original.parsed().stop_reason, StopReason::Error);
    let noncode = action
        .degraded_envelope(
            &original,
            ErrorClass::Transient,
            false,
            "eventlog://resolution".into(),
        )
        .unwrap();
    assert_eq!(noncode.parsed().stop_reason, StopReason::Error);
    assert_eq!(noncode.parsed().error_class, Some(ErrorClass::Transient));
    assert_eq!(noncode.parsed().usage, original.parsed().usage);
}

#[test]
fn frozen_schema_and_encoded_size_check_static_values_only() {
    let folder = tempfile::tempdir().unwrap();
    let schema = CompiledSchema::inline(
        json!({"type":"object","required":["ok"],"properties":{"ok":{"type":"boolean"}}}),
        folder.path(),
    )
    .unwrap();
    let valid: FailurePolicy =
        serde_json::from_value(json!({"default_output":{"structured":{"ok":false}}})).unwrap();
    valid.validate_defaults(Some(&schema), 1024).unwrap();
    assert!(valid.validate_defaults(Some(&schema), 1).is_err());
    let invalid: FailurePolicy =
        serde_json::from_value(json!({"default_output":{"structured":{"ok":"false"}}})).unwrap();
    assert!(invalid.validate_defaults(Some(&schema), 1024).is_err());
}

#[test]
fn adding_a_null_field_cannot_hide_a_changed_persisted_envelope() {
    use acpflow::{definition::LoadedDefinition, recovery, store::Store};
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("raw.db");
    let definition = LoadedDefinition::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scenario-a/flow.yaml"),
    )
    .unwrap();
    // Construct an original-format 007 pending fixture, before any events
    // exist. This is not rewriting the history of an instance made by 1.4.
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
    let mut frozen = definition.freeze();
    frozen.engine_semantics = None;
    let snapshot = acpflow::event::encode(&frozen).unwrap();
    let input = acpflow::event::encode(&json!({"text":"task"})).unwrap();
    let workspace = folder.path().to_str().unwrap();
    let new = acpflow::event::NewEvent {
        event_id: "raw:start".into(),
        flow_instance_id: "raw".into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: json!({"def_version":definition.def_version,"input_hash":acpflow::event::digest(input.as_bytes()),"snapshot_hash":acpflow::event::digest(snapshot.as_bytes()),"entry":"check","workspace_hash":acpflow::event::digest(workspace.as_bytes())}),
    };
    let mut event = acpflow::event::Event {
        seq: 1,
        event_id: new.event_id.clone(),
        prev_hash: acpflow::event::GENESIS.into(),
        hash: String::new(),
        content_hash: new.content_hash().unwrap(),
        ts: "2026-11-18T00:00:00Z".into(),
        flow_instance_id: "raw".into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: new.payload,
    };
    event.hash = event.calculate_hash().unwrap();
    connection.execute("INSERT INTO flow_instances VALUES('raw',?1,?2,'1',?3,?4,?5,'running','[\"raw:check\"]',?6,?6,1,?7)",rusqlite::params![definition.definition.flow.id,definition.def_version,snapshot,input,workspace,event.ts,event.hash]).unwrap();
    connection.execute("INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,last_event_seq) VALUES('raw:check','raw','check',1,'pending',1)",[]).unwrap();
    connection
        .execute(
            "INSERT INTO event_log VALUES(1,?1,?2,?3,?4,?5,'raw',NULL,'Start',?6)",
            rusqlite::params![
                event.event_id,
                event.prev_hash,
                event.hash,
                event.content_hash,
                event.ts,
                acpflow::event::encode(&event.payload).unwrap()
            ],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO outbox(consumer_id,event_id,seq) VALUES('local','raw:start',1)",
            [],
        )
        .unwrap();
    drop(connection);
    let mut store = Store::open(&db).unwrap();
    assert!(
        store
            .flow("raw")
            .unwrap()
            .definition
            .engine_semantics
            .is_none()
    );
    store.start_node("raw:check", "frozen").unwrap();
    let envelope = Envelope::normalize(
        EnvelopeMeta {
            node_id: "check".into(),
            attempt: 1,
            events_ref: "eventlog://raw".into(),
            started_at: "start".into(),
            finished_at: "finish".into(),
        },
        "ok".into(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap();
    store.complete_node("raw:check", &envelope).unwrap();
    recovery::scan(&store).unwrap();
    let before = store.node("raw:check").unwrap();
    let raw = before.raw_output_envelope().unwrap().to_owned();
    let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    value["error_class"] = json!(null);
    let changed = serde_json::to_string(&value).unwrap();
    assert_ne!(raw, changed);
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection
        .execute(
            "UPDATE node_instances SET output_envelope=?1 WHERE id='raw:check'",
            [changed],
        )
        .unwrap();
    assert!(matches!(
        recovery::scan(&store),
        Err(acpflow::Error::Corrupt)
    ));
    assert_eq!(store.events(Some("raw")).unwrap().len(), 3);
}
