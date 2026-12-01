//! Independent frozen v0.6 outputs checks. No developer test fixtures.
use acpflow::engine::Engine;
use acpflow::{
    definition::LoadedDefinition,
    envelope::Envelope,
    event::{self, NewEvent},
    recovery,
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn document(outputs: Option<Value>) -> Value {
    let mut value = json!({
        "acpflow_version":"1","flow":{"id":"independent-outputs","contract_version":"1"},
        "runtimes":{"unused":{"command":"independent-never-spawn"}},
        "nodes":[{"id":"answer","type":"agent","runtime":"unused",
            "input":{"template":"constant"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"begin","from":"start","to":"answer"},
            {"id":"done","from":"answer","to":"end"}]
    });
    if let Some(fields) = outputs {
        value["flow"]["outputs"] = fields;
    }
    value
}

fn load(dir: &Path, value: &Value) -> acpflow::Result<LoadedDefinition> {
    let path = dir.join("flow.json");
    std::fs::write(&path, value.to_string()).unwrap();
    LoadedDefinition::load(&path)
}

struct Case {
    dir: tempfile::TempDir,
    db: PathBuf,
    store: Store,
    node: String,
}
impl Case {
    fn new(doc: Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let definition = load(dir.path(), &doc).unwrap();
        let db = dir.path().join("state.db");
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow("flow", &definition, &json!({}), dir.path())
            .unwrap();
        let node = store.nodes("flow").unwrap().remove(0).id;
        Self {
            dir,
            db,
            store,
            node,
        }
    }
    fn complete(&mut self, structured: Value) {
        self.store.start_node(&self.node, "{}").unwrap();
        let node = self.store.node(&self.node).unwrap();
        let value = json!({"envelope_version":"1","node_id":node.node_id,
            "attempt":node.attempt,"reattempted":node.attempt>1,"text":"answer text",
            "stop_reason":"end_turn","structured":structured,"structured_provenance":null,
            "artifacts":[],"usage":{"input_tokens":null,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null},
            "events_ref":format!("eventlog://flow/{}/1",node.node_id),"started_at":"start","finished_at":"finish"});
        let envelope: Envelope = serde_json::from_value(value).unwrap();
        self.store.complete_node(&self.node, &envelope).unwrap();
    }
    fn finish(&mut self) {
        self.store
            .advance(&self.node, "end", json!({"edge":"done"}))
            .unwrap();
    }
}

fn mapping() -> Value {
    json!([{"name":"result","from":"nodes.answer.output.structured"}])
}

#[test]
fn independent_output_getters_reject_forged_event_payload_even_when_projection_matches() {
    let mut case = Case::new(document(Some(mapping())));
    case.complete(json!({"ok":true}));
    case.finish();
    assert!(recovery::scan(&case.store).is_ok());
    let raw = case.store.flow_output_raw("flow").unwrap().unwrap();
    let mut value: Value = serde_json::from_str(&raw).unwrap();
    value["finished_at"] = json!("forged finish");
    let forged = event::encode(&value).unwrap();
    let hash = event::digest(forged.as_bytes());
    let connection = rusqlite::Connection::open(&case.db).unwrap();
    connection
        .execute(
            "UPDATE flow_results SET envelope=?1,envelope_hash=?2",
            rusqlite::params![forged, hash],
        )
        .unwrap();
    connection
        .execute_batch("DROP TRIGGER event_log_no_update")
        .unwrap();
    connection.execute("UPDATE event_log SET payload=json_set(payload,'$.output_hash',?1) WHERE kind='FlowOutputsEvaluated'", [&hash]).unwrap();
    // Intentionally leave original hash/content_hash/prev_hash untouched.
    assert!(matches!(
        recovery::scan(&case.store),
        Err(acpflow::Error::Corrupt)
    ));
    let read = case.store.flow_output_raw("flow");
    assert!(
        matches!(read, Err(acpflow::Error::Corrupt)),
        "direct getter accepted invalid chain: {read:?}"
    );
    assert!(matches!(
        case.store.flow_output("flow"),
        Err(acpflow::Error::Corrupt)
    ));
}

#[test]
fn independent_mapping_preserves_false_zero_empty_and_null_without_fake_node() {
    let fields = json!([
        {"name":"zero","from":"nodes.answer.output.structured.zero"},
        {"name":"false","from":"nodes.answer.output.structured.flag"},
        {"name":"empty","from":"nodes.answer.output.structured.empty"},
        {"name":"null","from":"nodes.answer.output.structured.nil"},
        {"name":"text","from":"nodes.answer.output.text"},
        {"name":"class","from":"nodes.answer.output.error_class"}
    ]);
    let mut case = Case::new(document(Some(fields)));
    case.complete(json!({"zero":0,"flag":false,"empty":"","nil":null}));
    let raw = case
        .store
        .node(&case.node)
        .unwrap()
        .raw_output_envelope()
        .unwrap()
        .to_owned();
    assert!(
        serde_json::from_str::<Value>(&raw)
            .unwrap()
            .get("error_class")
            .is_some()
    );
    case.finish();
    let out = case.store.flow_output("flow").unwrap().unwrap();
    assert_eq!(
        out.structured,
        json!({"zero":0,"false":false,"empty":"","null":null,"text":"answer text","class":null})
    );
    assert_eq!(out.node_id, "@end");
    assert_eq!(out.attempt, 1);
    assert_eq!(out.structured_provenance.as_deref(), Some("flow_outputs"));
    assert_eq!(case.store.nodes("flow").unwrap().len(), 1);
    let value: Value =
        serde_json::from_str(&case.store.flow_output_raw("flow").unwrap().unwrap()).unwrap();
    assert!(value.get("sources").is_none());
    assert_eq!(value["error_class"], Value::Null);
    assert!(recovery::scan(&case.store).is_ok());
}

#[test]
fn independent_missing_is_failure_but_explicit_null_is_schema_controlled() {
    for (present, accepts_null, succeeded) in [
        (false, true, false),
        (true, true, true),
        (true, false, false),
    ] {
        let mut doc = document(Some(
            json!([{"name":"v","from":"nodes.answer.output.structured.value"}]),
        ));
        doc["flow"]["output_schema"] = json!({"type":"object","required":["v"],"properties":{"v":{"type":if accepts_null {"null"} else {"string"}}}});
        let mut case = Case::new(doc);
        case.complete(if present {
            json!({"value":null})
        } else {
            json!({})
        });
        case.finish();
        assert_eq!(
            case.store.flow("flow").unwrap().status,
            if succeeded {
                FlowStatus::Succeeded
            } else {
                FlowStatus::Failed
            }
        );
        assert_eq!(
            case.store.flow_output_raw("flow").unwrap().is_some(),
            succeeded
        );
        let events = case.store.events(Some("flow")).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind
                    == if succeeded {
                        "FlowOutputsEvaluated"
                    } else {
                        "FlowOutputFailed"
                    })
                .count(),
            1
        );
        assert!(recovery::scan(&case.store).is_ok());
    }
}

#[test]
fn independent_explicit_empty_outputs_differs_from_no_mapping() {
    for explicit in [false, true] {
        let mut case = Case::new(document(explicit.then(|| json!([]))));
        case.complete(json!({"original":7}));
        case.finish();
        let output = case.store.flow_output("flow").unwrap().unwrap();
        assert_eq!(
            output.structured,
            if explicit {
                json!({})
            } else {
                json!({"original":7})
            }
        );
        assert_eq!(output.node_id, if explicit { "@end" } else { "answer" });
    }
}

#[test]
fn independent_definition_rejects_bad_mapping_and_schema_contracts() {
    let dir = tempfile::tempdir().unwrap();
    let mut bads = Vec::new();
    for fields in [
        json!([{"name":"","from":"nodes.answer.output.text"}]),
        json!([{"name":"x","from":"nodes.answer.output.text"},{"name":"x","from":"nodes.answer.output.text"}]),
        json!([{"name":"x","from":"nodes.absent.output.text"}]),
        json!([{"name":"x","from":"nodes.answer.output.bogus"}]),
        json!([{"name":"x","from":"flow.input"}]),
        json!([{"name":"x","from":"nodes.answer.output.text + 1"}]),
    ] {
        bads.push(document(Some(fields)));
    }
    let mut schema_only = document(None);
    schema_only["flow"]["output_schema"] = json!({"type":"object"});
    bads.push(schema_only);
    let mut remote = document(Some(mapping()));
    remote["flow"]["output_schema"] = json!({"$ref":"https://example.invalid/remote-schema.json"});
    bads.push(remote);
    let mut reserved = document(Some(mapping()));
    reserved["nodes"][0]["id"] = json!("@end");
    bads.push(reserved);
    for bad in bads {
        assert!(load(dir.path(), &bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn independent_frozen_local_schema_and_definition_survive_disk_changes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("result.json"),
        r#"{"type":"object","required":["result"]}"#,
    )
    .unwrap();
    let mut doc = document(Some(mapping()));
    doc["flow"]["output_schema"] = json!({"$ref":"result.json"});
    let definition = load(dir.path(), &doc).unwrap();
    let db = dir.path().join("state.db");
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("flow", &definition, &json!({}), dir.path())
        .unwrap();
    let node = store.nodes("flow").unwrap().remove(0).id;
    let mut case = Case {
        dir,
        db,
        store,
        node,
    };
    assert_eq!(
        case.store
            .flow("flow")
            .unwrap()
            .definition
            .engine_semantics
            .as_deref(),
        Some("m2-1.4/v1")
    );
    std::fs::write(case.dir.path().join("result.json"), "false").unwrap();
    std::fs::write(
        case.dir.path().join("flow.json"),
        "invalid changed disk definition",
    )
    .unwrap();
    case.complete(json!(7));
    case.finish();
    let raw = case.store.flow_output_raw("flow").unwrap().unwrap();
    let events = case.store.events(Some("flow")).unwrap().len();
    for _ in 0..2 {
        case.finish();
        assert_eq!(case.store.flow_output_raw("flow").unwrap().unwrap(), raw);
    }
    assert_eq!(case.store.events(Some("flow")).unwrap().len(), events);
    let reopened = Store::open(&case.db).unwrap();
    assert_eq!(reopened.flow_output_raw("flow").unwrap().unwrap(), raw);
    assert!(recovery::scan(&reopened).is_ok());
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_output_event_projection_and_terminal_roll_back_together() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let mut case = Case::new(document(Some(mapping())));
    case.complete(json!(7));
    let before = case.store.events(Some("flow")).unwrap().len();
    let called = Arc::new(AtomicUsize::new(0));
    let capture = called.clone();
    case.store.before_projection(move |tx| {
        capture.fetch_add(1,Ordering::SeqCst);
        tx.execute_batch("CREATE TEMP TRIGGER independent_fail_result BEFORE INSERT ON flow_results BEGIN SELECT RAISE(ABORT,'independent deterministic rollback'); END;").unwrap();
    });
    assert!(matches!(
        case.store.advance(&case.node, "end", json!({})),
        Err(acpflow::Error::Storage)
    ));
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert_eq!(case.store.events(Some("flow")).unwrap().len(), before);
    assert_eq!(case.store.flow("flow").unwrap().status, FlowStatus::Running);
    assert!(case.store.flow_output_raw("flow").unwrap().is_none());
    assert!(recovery::scan(&case.store).is_ok());
    case.finish();
    assert_eq!(
        case.store.flow("flow").unwrap().status,
        FlowStatus::Succeeded
    );
}

#[test]
fn independent_cancel_before_terminal_prevents_outputs_and_success_is_immutable() {
    for cancel_first in [false, true] {
        let mut case = Case::new(document(Some(mapping())));
        case.complete(json!(7));
        if cancel_first {
            case.store
                .terminate("flow", FlowStatus::Cancelled, "external_cancel")
                .unwrap();
        }
        case.finish();
        let output = case.store.flow_output_raw("flow").unwrap();
        if cancel_first {
            assert!(output.is_none());
            assert_eq!(
                case.store.flow("flow").unwrap().status,
                FlowStatus::Cancelled
            );
        } else {
            case.store
                .terminate("flow", FlowStatus::Cancelled, "external_cancel")
                .unwrap();
            assert_eq!(
                case.store.flow("flow").unwrap().status,
                FlowStatus::Succeeded
            );
            assert_eq!(case.store.flow_output_raw("flow").unwrap(), output);
        }
        assert!(recovery::scan(&case.store).is_ok());
    }
}

#[test]
fn independent_each_result_projection_component_is_bound_to_control_event() {
    for sql in [
        "UPDATE flow_results SET envelope=json_set(envelope,'$.structured.result',99)",
        "UPDATE flow_results SET envelope_hash='forged'",
        "UPDATE flow_results SET sources=json_set(sources,'$[0].attempt',99)",
        "UPDATE flow_results SET sources=json_set(sources,'$[0].envelope_hash','forged')",
        "UPDATE flow_results SET sources=json_set(sources,'$[0].name','other')",
        "UPDATE flow_results SET event_id='flow:start'",
        "DELETE FROM flow_results",
    ] {
        let mut case = Case::new(document(Some(mapping())));
        case.complete(json!(7));
        case.finish();
        assert!(case.store.flow_output_raw("flow").unwrap().is_some());
        let c = rusqlite::Connection::open(&case.db).unwrap();
        c.execute_batch(sql).unwrap();
        assert!(
            matches!(
                case.store.flow_output_raw("flow"),
                Err(acpflow::Error::Corrupt)
            ),
            "accepted {sql}"
        );
        assert!(matches!(
            recovery::scan(&case.store),
            Err(acpflow::Error::Corrupt)
        ));
    }
}

#[test]
fn independent_outputs_usage_counts_all_committed_turns_once_not_field_sources() {
    let fields = json!([{"name":"one","from":"nodes.answer.output.structured"},{"name":"two","from":"nodes.answer.output.structured"}]);
    let mut case = Case::new(document(Some(fields)));
    for (turn, input, output) in [("first", 7, Some(3)), ("second", 11, None)] {
        for (suffix, kind, payload) in [
            (
                "dispatch",
                "prompt_dispatch",
                json!({"turn_id":turn,"attempt":1}),
            ),
            (
                "usage",
                "usage_update",
                json!({"turn_id":turn,"attempt":1,"source":"prompt_response","usage":{"input_tokens":input,"output_tokens":output,"cache_read_tokens":0,"cache_write_tokens":null}}),
            ),
        ] {
            case.store
                .record(NewEvent {
                    event_id: format!("flow:{turn}:{suffix}"),
                    flow_instance_id: "flow".into(),
                    node_instance_id: Some(case.node.clone()),
                    kind: kind.into(),
                    payload,
                })
                .unwrap();
        }
    }
    case.complete(json!(7));
    case.finish();
    let out = case.store.flow_output("flow").unwrap().unwrap();
    assert_eq!(out.usage.input_tokens, Some(18));
    assert!(out.usage.output_tokens.is_none());
    assert_eq!(out.usage.cache_read_tokens, Some(0));
    assert!(out.usage.cache_write_tokens.is_none());
    assert_eq!(case.store.flow_metering("flow").unwrap().turns, 2);
    assert!(recovery::scan(&case.store).is_ok());
}

type Rows = std::collections::BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>;
fn snapshot(connection: &rusqlite::Connection) -> Rows {
    let names=connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap()
        .query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    let mut result = Rows::new();
    for name in names {
        let mut statement = connection
            .prepare(&format!(
                "SELECT * FROM \"{}\" ORDER BY rowid",
                name.replace('"', "\"\"")
            ))
            .unwrap();
        let n = statement.column_count();
        let rows = statement
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get(i))
                    .collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        result.insert(name, rows);
    }
    result
}

#[test]
#[ignore = "requires closed archived schema007 database via ACPFLOW_VERIFY_OUTPUTS_HISTORY_DB"]
fn independent_real_schema007_upgrade_preserves_raw_rows_and_failed_ddl_rolls_back() {
    let source = std::env::var_os("ACPFLOW_VERIFY_OUTPUTS_HISTORY_DB")
        .expect("explicit archived fixture required");
    let dir = tempfile::tempdir().unwrap();
    for fail_migration in [false, true] {
        let db = dir.path().join(if fail_migration {
            "rollback.db"
        } else {
            "upgrade.db"
        });
        std::fs::copy(&source, &db).unwrap();
        let c = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(
            c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            7
        );
        if fail_migration {
            c.execute_batch("CREATE TABLE flow_results(independent_fault INTEGER)")
                .unwrap();
        }
        let before = snapshot(&c);
        let schema: Vec<(String, String)> = c
            .prepare("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        drop(c);
        let opened = Store::open(&db);
        if fail_migration {
            assert!(opened.is_err());
        } else {
            let store = opened.unwrap();
            assert!(recovery::scan(&store).is_ok());
            for flow in store.flows().unwrap() {
                assert!(flow.definition.engine_semantics.is_none());
                assert!(store.flow_output_raw(&flow.id).unwrap().is_none());
            }
        }
        let after_connection = rusqlite::Connection::open(&db).unwrap();
        let after = snapshot(&after_connection);
        for (name, rows) in &before {
            assert_eq!(after.get(name), Some(rows), "old rows changed in {name}");
        }
        for (name, sql) in schema {
            let actual: String = after_connection
                .query_row("SELECT sql FROM sqlite_master WHERE name=?1", [name], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(actual, sql);
        }
        assert_eq!(
            after_connection
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            if fail_migration { 7 } else { 9 }
        );
        if fail_migration {
            assert_eq!(before, after);
        }
    }
    let rejected = dir.path().join("unsupported-semantics.db");
    std::fs::copy(&source, &rejected).unwrap();
    let connection = rusqlite::Connection::open(&rejected).unwrap();
    connection.execute(
        "UPDATE flow_instances SET definition_snapshot=json_set(definition_snapshot,'$.engine_semantics','independent-unsupported/v999')",
        [],
    ).unwrap();
    let before = snapshot(&connection);
    let schema_before: Vec<(String, String)> = connection
        .prepare("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    drop(connection);
    assert!(matches!(
        Store::open(&rejected),
        Err(acpflow::Error::Code(
            acpflow::code::CodeError::IncompatibleExecutor
        ))
    ));
    let connection = rusqlite::Connection::open(&rejected).unwrap();
    assert_eq!(snapshot(&connection), before);
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
    let schema_after: Vec<(String, String)> = connection
        .prepare("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(schema_before, schema_after);
}

struct CrossPeer {
    _reader: std::io::BufReader<std::net::TcpStream>,
    writer: std::net::TcpStream,
    hello: Value,
}
impl CrossPeer {
    async fn accept(listener: &std::net::TcpListener) -> Self {
        let copy = listener.try_clone().unwrap();
        let address = listener.local_addr().unwrap();
        let pending = tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let (stream, _) = copy.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(15)))
                .unwrap();
            let writer = stream.try_clone().unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            Self {
                _reader: reader,
                writer,
                hello: serde_json::from_str(&line).unwrap(),
            }
        });
        match tokio::time::timeout(std::time::Duration::from_secs(20), pending).await {
            Ok(r) => r.unwrap(),
            Err(_) => {
                let _ = std::net::TcpStream::connect(address);
                panic!("outputs cross peer watchdog")
            }
        }
    }
    fn success(&mut self, text: String, input: u64, output: u64) {
        use std::io::Write;
        writeln!(
            self.writer,
            "{}",
            json!({"op":"success","text":text,"input":input,"output":output})
        )
        .unwrap();
        self.writer.flush().unwrap();
    }
    fn json(&mut self, value: Value) {
        self.success(format!("```json\n{value}\n```"), 3, 5);
    }
}
fn cross_runtime(d: &mut Value, port: u16) {
    d["runtimes"]["unused"] = json!({"command":if cfg!(windows) { "python" } else { "python3" },"args":[Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/verify_m2_fan_out_peer.py"),port.to_string()]});
}
fn cross_agent(id: &str, template: &str, structured: bool) -> Value {
    json!({"id":id,"type":"agent","runtime":"unused","input":{"template":template},"output_contract":if structured{json!({"structured":"json_final","schema_ref":"cross.json"})}else{json!({"structured":"none"})},"limits":{"timeout":"30s"}})
}
fn cross_schema(dir: &Path) {
    std::fs::write(
        dir.join("cross.json"),
        r#"{"type":"object","required":["round"],"properties":{"round":{"type":"integer"}}}"#,
    )
    .unwrap();
}
async fn cross_outcome(
    task: tokio::task::JoinHandle<acpflow::Result<acpflow::engine::Outcome>>,
) -> FlowStatus {
    tokio::time::timeout(std::time::Duration::from_secs(25), task)
        .await
        .expect("outputs cross driver watchdog")
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cross_loop_mapping_uses_real_final_round_source() {
    let dir = tempfile::tempdir().unwrap();
    cross_schema(dir.path());
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = document(Some(
        json!([{"name":"round","from":"nodes.answer.output.structured.round"}]),
    ));
    cross_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0] = cross_agent(
        "answer",
        "round input {{flow.input.structured.round}}",
        true,
    );
    d["edges"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"exhausted","from":"answer","to":"end"}));
    d["loop_region"] = json!({"id":"repeat","max_iterations":2,"body":["nodes.answer"],"exit_gate":"nodes.answer.output.structured.round == 2","on_exhausted":"exhausted"});
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create(
            "flow",
            &definition,
            &json!({"structured":{"round":0}}),
            dir.path(),
        )
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    for round in 1..=2 {
        let mut peer = CrossPeer::accept(&listener).await;
        assert!(
            peer.hello["prompt"]
                .as_str()
                .unwrap()
                .contains(&format!("round input {}", round - 1))
        );
        peer.json(json!({"round":round}));
    }
    assert_eq!(cross_outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let nodes = s.nodes("flow").unwrap();
    assert_eq!(nodes.len(), 2);
    let last = nodes.iter().find(|n| n.iteration == Some(2)).unwrap();
    assert_eq!(
        s.flow_output("flow").unwrap().unwrap().structured,
        json!({"round":2})
    );
    let c = rusqlite::Connection::open(&db).unwrap();
    let source: String = c
        .query_row(
            "SELECT sources FROM flow_results WHERE flow_instance_id='flow'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let source: Value = serde_json::from_str(&source).unwrap();
    assert_eq!(source[0]["node_instance_id"], last.id);
    assert_eq!(source[0]["iteration"], 2);
    assert_eq!(source[0]["envelope_hash"], last.output_hash().unwrap());
    assert_eq!(s.flow_metering("flow").unwrap().turns, 2);
    assert_eq!(
        s.events(Some("flow"))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "LoopRoundClosed")
            .count(),
        1
    );
    let raw = s.flow_output_raw("flow").unwrap();
    drop(s);
    let reopened = Store::open(&db).unwrap();
    assert_eq!(reopened.flow_output_raw("flow").unwrap(), raw);
    assert!(recovery::scan(&reopened).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cross_final_round_skip_cannot_reuse_previous_branch_output() {
    let dir = tempfile::tempdir().unwrap();
    cross_schema(dir.path());
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = document(Some(
        json!([{"name":"old","from":"nodes.optional.output.text"}]),
    ));
    cross_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"] = json!([cross_agent("head","head:{{flow.input.structured.round}}",true),{"id":"choose","type":"gate","input":{"source":"nodes.head.output"},"default_edge":"skip"},cross_agent("optional","optional",false),cross_agent("tail","tail",true)]);
    d["edges"] = json!([{"id":"begin","from":"start","to":"head"},{"id":"choose","from":"head","to":"choose"},{"id":"take","from":"choose","to":"optional","when":"structured.take == true"},{"id":"skip","from":"choose","to":"tail"},{"id":"merge","from":"optional","to":"tail"},{"id":"done","from":"tail","to":"end"},{"id":"exhausted","from":"tail","to":"end"}]);
    d["loop_region"] = json!({"id":"repeat","max_iterations":2,"body":["nodes.head","nodes.choose","nodes.optional","nodes.tail"],"exit_gate":"nodes.tail.output.structured.round == 2","on_exhausted":"exhausted"});
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create(
            "flow",
            &definition,
            &json!({"structured":{"round":0}}),
            dir.path(),
        )
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    for (marker, reply) in [
        ("head:0", json!({"round":1,"take":true})),
        ("optional", json!(null)),
        ("tail", json!({"round":1})),
        ("head:1", json!({"round":2,"take":false})),
        ("tail", json!({"round":2})),
    ] {
        let mut peer = CrossPeer::accept(&listener).await;
        assert!(peer.hello["prompt"].as_str().unwrap().contains(marker));
        if marker == "optional" {
            peer.success("first-round-only".into(), 3, 5);
        } else {
            peer.json(reply);
        }
    }
    assert_eq!(cross_outcome(task).await, FlowStatus::Failed);
    let s = Store::open_read_only(&db).unwrap();
    let nodes = s.nodes("flow").unwrap();
    assert_eq!(nodes.iter().filter(|n| n.node_id == "optional").count(), 1);
    assert!(
        nodes
            .iter()
            .all(|n| n.status == acpflow::state::NodeStatus::Succeeded)
    );
    let tail = nodes
        .iter()
        .find(|n| n.node_id == "tail" && n.iteration == Some(2))
        .unwrap();
    let round = s.loop_round(tail).unwrap().unwrap();
    assert_eq!(round.plan["optional"].state, "not_selected");
    assert!(round.plan["optional"].instance_id.is_none());
    assert_eq!(s.flow_metering("flow").unwrap().turns, 5);
    let events = s.events(Some("flow")).unwrap();
    let closed = events.iter().find(|e| e.kind == "LoopRoundClosed").unwrap();
    let failed = events
        .iter()
        .find(|e| e.kind == "FlowOutputFailed")
        .unwrap();
    assert!(closed.seq < failed.seq);
    assert_eq!(failed.payload["code"], "missing_output");
    assert!(s.flow_output_raw("flow").unwrap().is_none());
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cross_fanout_mapping_and_duplicate_fields_do_not_double_turn_usage() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = document(Some(
        json!([{"name":"one","from":"nodes.answer.output.structured"},{"name":"two","from":"nodes.answer.output.structured"}]),
    ));
    cross_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0]["fan_out"] = json!({"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"});
    d["nodes"][0]["input"]["template"] = json!("{{index}}");
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({"items":[5,4]}), dir.path())
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    let mut a = CrossPeer::accept(&listener).await;
    let mut b = CrossPeer::accept(&listener).await;
    if a.hello["prompt"] == "1" {
        std::mem::swap(&mut a, &mut b);
    }
    assert_eq!(a.hello["prompt"], "0");
    assert_eq!(b.hello["prompt"], "1");
    a.success("child-0".into(), 3, 5);
    b.success("child-1".into(), 7, 11);
    assert_eq!(cross_outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let output = s.flow_output("flow").unwrap().unwrap();
    assert_eq!(output.structured["one"], output.structured["two"]);
    assert_eq!(output.structured["one"][0]["text"], "child-0");
    assert_eq!(output.structured["one"][1]["text"], "child-1");
    assert_eq!(output.usage.input_tokens, Some(10));
    assert_eq!(output.usage.output_tokens, Some(16));
    assert_eq!(output.usage.cache_read_tokens, Some(4));
    assert_eq!(output.usage.cache_write_tokens, Some(6));
    assert_eq!(s.flow_metering("flow").unwrap().turns, 2);
    assert_eq!(
        s.events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "prompt_dispatch")
            .count(),
        2
    );
    let parent = s.nodes("flow").unwrap().remove(0);
    let children = s.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(children.len(), 2);
    for child in children {
        assert_eq!(s.flow(&child).unwrap().status, FlowStatus::Succeeded);
    }
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cross_approval_both_decisions_map_without_execution_failure() {
    for approved in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let mut d = document(Some(
            json!([{"name":"approved","from":"nodes.answer.output.structured.approved"},{"name":"decision","from":"nodes.answer.output.structured.decision"},{"name":"request","from":"nodes.answer.output.structured.request_id"}]),
        ));
        d["nodes"][0] = json!({"id":"answer","type":"approval","input":{"template":"Review"},"approve_edge":"yes","reject_edge":"no"});
        d["edges"] = json!([{"id":"begin","from":"start","to":"answer"},{"id":"yes","from":"answer","to":"end"},{"id":"no","from":"answer","to":"end"}]);
        let definition = load(dir.path(), &d).unwrap();
        let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
        engine
            .create("flow", &definition, &json!({}), dir.path())
            .unwrap();
        assert_eq!(
            engine.drive("flow").await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let mut s = Store::open(&db).unwrap();
        let node = s.nodes("flow").unwrap().remove(0);
        s.decide(&node.id, None, approved, "").unwrap();
        drop(s);
        assert_eq!(
            engine.drive("flow").await.unwrap().status,
            FlowStatus::Succeeded
        );
        let s = Store::open_read_only(&db).unwrap();
        let output = s.flow_output("flow").unwrap().unwrap();
        assert_eq!(output.structured["approved"], approved);
        assert_eq!(
            output.structured["decision"],
            if approved { "approved" } else { "rejected" }
        );
        assert!(!output.structured["request"].as_str().unwrap().is_empty());
        assert_eq!(output.usage.input_tokens, Some(0));
        assert_eq!(s.flow_metering("flow").unwrap().turns, 0);
        assert!(s.failure_resolution(&node.id).unwrap().is_none());
        assert_eq!(
            s.events(Some("flow"))
                .unwrap()
                .iter()
                .filter(|e| e.kind == "process_spawned" || e.kind == "NodeFailed")
                .count(),
            0
        );
        assert!(recovery::scan(&s).is_ok());
        engine.shutdown().await;
    }
}

#[test]
fn independent_cross_implicit_output_is_last_effective_degraded_raw_not_earlier_success() {
    let mut d = document(None);
    let original = d["nodes"][0].clone();
    d["nodes"] = json!([cross_agent("early", "early", false), original]);
    d["nodes"][1]["on_failure"] = json!({"default_output":{"structured":{"degraded_value":true}}});
    d["edges"] = json!([{"id":"begin","from":"start","to":"early"},{"id":"next","from":"early","to":"answer"},{"id":"done","from":"answer","to":"end"}]);
    let mut case = Case::new(d);
    case.complete(json!({"old":7}));
    let earlier = case
        .store
        .node(&case.node)
        .unwrap()
        .raw_output_envelope()
        .unwrap()
        .to_owned();
    case.store.advance(&case.node, "answer", json!({})).unwrap();
    case.node = case.store.flow("flow").unwrap().current_node_ids[0].clone();
    case.store.start_node(&case.node, "{}").unwrap();
    case.store
        .fail_node(
            &case.node,
            acpflow::state::ErrorClass::Permanent,
            "controlled",
        )
        .unwrap();
    assert!(case.store.resolve_failure(&case.node, &[]).unwrap());
    let r = case.store.failure_resolution(&case.node).unwrap().unwrap();
    let raw = case.store.flow_output_raw("flow").unwrap().unwrap();
    assert_eq!(Some(raw.as_str()), r.effective_envelope.as_deref());
    assert_ne!(raw, earlier);
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["node_id"], "answer");
    assert_eq!(parsed["structured_provenance"], "degraded");
    assert_eq!(
        case.store.node(&case.node).unwrap().status,
        acpflow::state::NodeStatus::Failed
    );
    let count = case.store.events(Some("flow")).unwrap().len();
    case.store.resolve_failure(&case.node, &[]).unwrap();
    assert_eq!(case.store.events(Some("flow")).unwrap().len(), count);
    assert!(recovery::scan(&case.store).is_ok());
}

#[test]
fn independent_cross_route_to_end_without_any_effective_output_fails_unless_empty_explicit() {
    for explicit in [false, true] {
        let mut d = document(explicit.then(|| json!([])));
        d["nodes"][0]["on_failure"] = json!({"route":"failure"});
        d["edges"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"failure","from":"answer","to":"end"}));
        let mut case = Case::new(d);
        case.store.start_node(&case.node, "{}").unwrap();
        case.store
            .fail_node(
                &case.node,
                acpflow::state::ErrorClass::Permanent,
                "controlled",
            )
            .unwrap();
        assert!(case.store.resolve_failure(&case.node, &[]).unwrap());
        let r = case.store.failure_resolution(&case.node).unwrap().unwrap();
        assert_eq!(r.action, "route");
        assert!(r.effective_envelope.is_none());
        let events = case.store.events(Some("flow")).unwrap();
        let routed = events
            .iter()
            .find(|e| e.kind == "NodeFailedRouted")
            .unwrap();
        let terminal = events
            .iter()
            .find(|e| matches!(e.kind.as_str(), "FlowOutputsEvaluated" | "FlowOutputFailed"))
            .unwrap();
        assert!(routed.seq < terminal.seq);
        if explicit {
            assert_eq!(
                case.store.flow("flow").unwrap().status,
                FlowStatus::Succeeded
            );
            assert_eq!(
                case.store.flow_output("flow").unwrap().unwrap().structured,
                json!({})
            );
        } else {
            assert_eq!(case.store.flow("flow").unwrap().status, FlowStatus::Failed);
            assert_eq!(terminal.kind, "FlowOutputFailed");
            assert_eq!(terminal.payload["code"], "no_effective_output");
            assert!(case.store.flow_output_raw("flow").unwrap().is_none());
        }
        assert!(recovery::scan(&case.store).is_ok());
    }
}
