//! Independent F8 gate. Authored from approved requirements, not developer tests.
//! v0.6 maintenance: legacy cases use schema007 data; original assertions remain.
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
use acpflow::{
    Error,
    definition::LoadedDefinition,
    event::{self, NewEvent},
    recovery,
    store::Store,
};
use serde_json::{Value, json};
use std::{path::Path, process::Command, time::Instant};

const MASK: &str = "[REDACTED]";
fn redact(s: &str, secrets: &[&str]) -> String {
    event::redact(
        &json!(s),
        &secrets.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>(),
    )
    .as_str()
    .unwrap()
    .into()
}
fn setup(root: &Path, secrets: Value) -> Store {
    let schema = json!({"type":"object","properties":{"password":{"type":"string","description":"Bearer frozen-schema-value"}},"description":"sk-frozen_schema_123","additionalProperties":true});
    std::fs::write(root.join("schema.json"), schema.to_string()).unwrap();
    std::fs::write(
        root.join("flow.yaml"),
        r#"acpflow_version: '1'
flow:
  id: independent
  contract_version: '1'
  input_schema: {type: object, description: 'secret=inline-schema-value'}
runtimes:
  local: {command: unused}
nodes:
  - id: a
    type: agent
    runtime: local
    input: {template: hello}
    output_contract: {structured: json_final, schema_ref: ./schema.json}
edges:
  - {id: begin, from: start, to: a}
  - {id: done, from: a, to: end}
"#,
    )
    .unwrap();
    let def = LoadedDefinition::load(&root.join("flow.yaml")).unwrap();
    legacy_schema7::create(&root.join("db.sqlite"), "f", &def, &secrets, root);
    Store::open(&root.join("db.sqlite")).unwrap()
}
fn audit(id: &str, kind: &str, payload: Value) -> NewEvent {
    NewEvent {
        event_id: id.into(),
        flow_instance_id: "f".into(),
        node_instance_id: None,
        kind: kind.into(),
        payload,
    }
}

#[test]
fn unknown_patterns_and_escaped_quoted_assignments() {
    let pem = format!(
        "before -----{} RSA PRIVATE KEY-----\r\nabc\r\n-----END RSA PRIVATE KEY----- after",
        "BEGIN"
    );
    for (raw, expected) in [
        ("Auth bEaReR abC9._~+/=- end", "Auth bEaReR [REDACTED] end"),
        (
            "密码 api-key = \"a\\\"b,c;d\" 后",
            "密码 api-key = [REDACTED] 后",
        ),
        (
            "refresh_token:'a\\'b' tail",
            "refresh_token:[REDACTED] tail",
        ),
        (
            "access-token=abc; password:123, secret=456",
            "access-token=[REDACTED]; password:[REDACTED], secret=[REDACTED]",
        ),
        ("x sk-abcdefgh_123 y", "x [REDACTED] y"),
        (pem.as_str(), "before [REDACTED] after"),
    ] {
        assert_eq!(redact(raw, &[]), expected, "{raw}");
    }
}

#[test]
fn known_secrets_overlap_short_unicode_and_mask_integrity() {
    assert_eq!(
        redact("秘密测试与ababa", &["秘密", "测试", "aba", "bab"]),
        "[REDACTED]与[REDACTED]a"
    );
    assert_eq!(redact("ababa", &["aba", "bab", "ba"]), MASK);
    assert_eq!(
        redact(
            &format!(
                "-----{} PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----",
                "BEGIN"
            ),
            &["E", "x", "REDACTED", ""]
        ),
        MASK
    );
    assert_eq!(
        redact(
            "Bearer abcdef password=hello sk-abcdefgh",
            &["a", "REDACTED"]
        ),
        "Be[REDACTED]rer [REDACTED] p[REDACTED]ssword=[REDACTED] [REDACTED]"
    );
    let raw = json!({"AUTHORIZATION":"opaque", "nested":[{"prompt":"all", "value":"Bearer hidden"}], "plain":12});
    let out = event::redact(&raw, &[]);
    assert_eq!(out["AUTHORIZATION"], MASK);
    assert_eq!(out["nested"][0]["prompt"], MASK);
    assert_eq!(out["nested"][0]["value"], "Bearer [REDACTED]");
    assert_eq!(out["plain"], 12);
    assert_eq!(raw["AUTHORIZATION"], "opaque");
}

#[test]
fn raw_fingerprint_dedup_conflict_sqlite_and_cli() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = setup(dir.path(), json!({}));
    let new = audit(
        "unknown",
        "session_update",
        json!({"meta":"Bearer first-private-token"}),
    );
    let fingerprint = new.content_hash().unwrap();
    assert!(store.record(new.clone()).unwrap().inserted);
    assert!(!store.record(new.clone()).unwrap().inserted);
    let mut other = new.clone();
    other.payload["meta"] = json!("Bearer second-private-token");
    assert!(matches!(store.record(other), Err(Error::Conflict)));
    let event = store.events(None).unwrap().pop().unwrap();
    assert_eq!(event.content_hash, fingerprint);
    assert_eq!(event.hash, event.calculate_hash().unwrap());
    assert_eq!(event.payload["meta"], "Bearer [REDACTED]");
    assert_eq!(new.payload["meta"], "Bearer first-private-token");
    drop(store);
    let sql = rusqlite::Connection::open(dir.path().join("db.sqlite")).unwrap();
    let payload: String = sql
        .query_row(
            "SELECT payload FROM event_log WHERE event_id='unknown'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!payload.contains("first-private-token"));
    let out = Command::new(env!("CARGO_BIN_EXE_acpflow"))
        .args(["events", "--db"])
        .arg(dir.path().join("db.sqlite"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("[REDACTED]"));
    assert!(!stdout.contains("first-private-token"));
    let reopened = Store::open(&dir.path().join("db.sqlite")).unwrap();
    recovery::scan(&reopened).unwrap();
}

#[test]
fn control_exemptions_are_top_level_kind_specific_and_schema_not_exempt() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = setup(dir.path(), json!({"secret":"a"}));
    let start = store.events(None).unwrap().remove(0);
    assert_eq!(start.payload["entry"], "a");
    store.start_node("f:a", "password=private-input").unwrap();
    let start_node = store.events(None).unwrap().pop().unwrap();
    assert_eq!(
        start_node.payload["input_hash"],
        event::digest(b"password=private-input")
    );
    store.record(audit("control", "session_update", json!({"turn_id":"Bearer trusted", "attempt":1,"nested":{"turn_id":"Bearer untrusted"},"schema":{"description":"secret=bad"},"definition":{"schemas":{"description":"Bearer bad"}},"input_hash":"Bearer wrong-kind"}))).unwrap();
    let result = store.events(None).unwrap().pop().unwrap().payload;
    assert_eq!(result["turn_id"], "Bearer trusted");
    assert_eq!(result["nested"]["turn_id"], "Be[REDACTED]rer [REDACTED]");
    assert!(!result["schema"].to_string().contains("bad"));
    assert!(!result["definition"].to_string().contains("Bearer bad"));
    assert_ne!(result["input_hash"], "Bearer wrong-kind");
    assert!(matches!(
        store.record(audit(
            "flowcreated",
            "FlowCreated",
            json!({"schema":"Bearer bad"})
        )),
        Err(Error::Transition)
    ));
    recovery::scan(&store).unwrap();
}

#[test]
fn frozen_schema_and_resume_survive_changed_source_files_and_short_secret() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = setup(dir.path(), json!({"secret":"a"}));
    let frozen = event::encode(&store.flow("f").unwrap().definition).unwrap();
    assert!(frozen.contains("frozen-schema-value"));
    store.start_node("f:a", "Bearer input-state").unwrap();
    store.set_session("f:a", "sk-session_state_123", 1).unwrap();
    std::fs::write(dir.path().join("schema.json"), "broken").unwrap();
    std::fs::remove_file(dir.path().join("flow.yaml")).unwrap();
    drop(store);
    let reopened = Store::open(&dir.path().join("db.sqlite")).unwrap();
    assert_eq!(
        event::encode(&reopened.flow("f").unwrap().definition).unwrap(),
        frozen
    );
    let node = reopened.node("f:a").unwrap();
    assert_eq!(node.input_snapshot.as_deref(), Some("Bearer input-state"));
    assert_eq!(node.resume_token.as_deref(), Some("sk-session_state_123"));
    let actions = recovery::scan(&reopened).unwrap();
    assert!(matches!(
        &actions[0].1,
        recovery::RecoveryAction::Resume { attempt: 1, .. }
    ));
}

#[test]
fn pre_f8_v3_history_is_verified_without_rewriting() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = setup(dir.path(), json!({}));
    let original = audit(
        "legacy",
        "session_update",
        json!({"meta":"Bearer legacy-visible"}),
    );
    store.record(original.clone()).unwrap();
    let mut old = store.events(None).unwrap().pop().unwrap();
    old.payload = original.payload;
    old.hash = old.calculate_hash().unwrap();
    drop(store);
    let sql = rusqlite::Connection::open(dir.path().join("db.sqlite")).unwrap();
    sql.execute_batch("DROP TRIGGER event_log_no_update;")
        .unwrap();
    sql.execute(
        "UPDATE event_log SET payload=?1,hash=?2 WHERE event_id='legacy'",
        rusqlite::params![old.payload.to_string(), old.hash],
    )
    .unwrap();
    sql.execute(
        "UPDATE flow_instances SET last_event_hash=?1 WHERE id='f'",
        [&old.hash],
    )
    .unwrap();
    sql.execute_batch("CREATE TRIGGER event_log_no_update BEFORE UPDATE ON event_log BEGIN SELECT RAISE(ABORT,'event log is append only'); END;").unwrap();
    drop(sql);
    let mut reopened = Store::open(&dir.path().join("db.sqlite")).unwrap();
    recovery::scan(&reopened).unwrap();
    reopened
        .record(audit(
            "modern",
            "session_update",
            json!({"meta":"Bearer modern-hidden"}),
        ))
        .unwrap();
    let events = reopened.events(None).unwrap();
    assert_eq!(events[1].payload["meta"], "Bearer legacy-visible");
    assert_eq!(events[1].hash, old.hash);
    assert_eq!(events[2].prev_hash, old.hash);
    assert_eq!(events[2].payload["meta"], "Bearer [REDACTED]");
}

#[test]
fn completed_output_hash_and_terminal_route_remain_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = setup(dir.path(), json!({"secret":"e"}));
    store.start_node("f:a", "input").unwrap();
    let output: acpflow::envelope::Envelope = serde_json::from_value(json!({
        "envelope_version":"1", "node_id":"a", "attempt":1,"reattempted":false,
        "text":"Bearer output-private", "stop_reason":"end_turn", "structured":{},
        "structured_provenance":"json_final", "artifacts":[],"usage":{
            "input_tokens":null,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null},
        "events_ref":"f", "started_at":"0.000Z","finished_at":"1.000Z"
    })).unwrap();
    store.complete_node("f:a", &output).unwrap();
    let completed = store.events(None).unwrap().pop().unwrap();
    assert_eq!(
        completed.payload["output_hash"],
        event::digest(event::encode(&output).unwrap().as_bytes())
    );
    assert_eq!(completed.payload["envelope"]["text"], MASK);
    store
        .advance("f:a", "end", json!({"meta":"Bearer decision-secret"}))
        .unwrap();
    let edge = store.events(None).unwrap().pop().unwrap();
    assert_eq!(edge.payload["to"], "end");
    assert_ne!(edge.payload["decision"]["meta"], "Bearer decision-secret");
    drop(store);
    let reopened = Store::open(&dir.path().join("db.sqlite")).unwrap();
    assert!(recovery::scan(&reopened).unwrap().is_empty());
    assert_eq!(
        reopened.completed_outputs("f").unwrap()["a"].text,
        output.text
    );
}

#[test]
fn false_positive_and_explicit_miss_boundary() {
    let lowercase_pem = format!(
        "-----{} private key-----abc-----end private key-----",
        "begin"
    );
    assert_eq!(
        redact("Bearer documentation password=example sk-example123", &[]),
        "Bearer [REDACTED] password=[REDACTED] [REDACTED]"
    );
    for raw in [
        "Basic YWJjOmRlZg==",
        "token=unclassified",
        "sk-short",
        lowercase_pem.as_str(),
        "api key=space-separated",
        "Bearer 密码",
        "ordinary opaquecredential",
    ] {
        assert_eq!(redact(raw, &[]), raw);
    }
    // JSON object keys remain unchanged; the gate does not claim to scan keys.
    let raw = json!({"Bearer object-key-value":"harmless"});
    assert!(
        event::redact(&raw, &[])
            .get("Bearer object-key-value")
            .is_some()
    );
}

#[test]
fn long_inputs_cost_and_many_adjacent_matches() {
    for n in [1 << 20, 4 << 20] {
        let raw = format!(
            "{}-----{} PRIVATE KEY-----{}",
            "x".repeat(n),
            "BEGIN",
            "a".repeat(n)
        );
        let clock = Instant::now();
        let out = redact(&raw, &[]);
        println!(
            "independent_f8 unclosed_pem_bytes={} elapsed_ms={}",
            raw.len(),
            clock.elapsed().as_millis()
        );
        assert_eq!(out, raw);
    }
    let raw = "Bearer tok secret='abc' sk-abcdefgh ".repeat(20_000);
    let clock = Instant::now();
    let out = redact(&raw, &[]);
    println!(
        "independent_f8 repeated_bytes={} elapsed_ms={}",
        raw.len(),
        clock.elapsed().as_millis()
    );
    assert!(!out.contains("tok"));
    assert!(!out.contains("abc"));
    assert!(!out.contains("abcdefgh"));
    let raw = "a".repeat(2 << 20);
    let clock = Instant::now();
    assert_eq!(redact(&raw, &["a", "a", "aa", "aaa", "a"]), MASK);
    println!(
        "independent_f8 dense_known_bytes={} elapsed_ms={}",
        raw.len(),
        clock.elapsed().as_millis()
    );
}
