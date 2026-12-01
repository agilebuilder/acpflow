//! Independent M2 1.3 contract checks, authored from the frozen acceptance plan.
//! No implementation-author test modules or fixtures are imported.
use acpflow::{definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc};
#[path = "support/independent_legacy_schema.rs"]
mod legacy_schema;

fn document(fan: Value) -> Value {
    json!({"acpflow_version":"1", "flow":{"id":"independent-foreach","contract_version":"1"},
        "runtimes":{"r":{"command":"acpflow-independent-deliberately-absent-executable","args":[]}},
        "nodes":[{"id":"work","type":"agent","runtime":"r",
            "input":{"template":"{{index}}:{{item}}/{{flow.input.marker}}"},
            "output_contract":{"structured":"none"},"fan_out":fan}],
        "edges":[{"id":"begin","from":"start","to":"work"},{"id":"done","from":"work","to":"end"}]})
}
fn fan() -> Value {
    json!({"items":"flow.input.items","max_items":3,"concurrency":2})
}
fn load(dir: &Path, value: &Value) -> acpflow::Result<LoadedDefinition> {
    let p = dir.join("independent-flow.yaml");
    fs::write(&p, serde_yaml::to_string(value).unwrap()).unwrap();
    LoadedDefinition::load(&p)
}
fn engine(path: &Path) -> Engine {
    Engine::new(Store::open(path).unwrap(), Arc::new(|_| Ok(())))
}

#[test]
fn independent_definition_configuration_table() {
    let dir = tempfile::tempdir().unwrap();
    assert!(load(dir.path(), &document(fan())).is_ok());
    for (key, value) in [
        ("max_items", json!(0)),
        ("max_items", json!(-1)),
        ("max_items", json!(1.5)),
        ("concurrency", json!(0)),
        ("concurrency", json!(17)),
        ("concurrency", json!(-1)),
        ("concurrency", json!(1.5)),
        ("failure_policy", json!("best_effort")),
        ("surprise", json!(true)),
    ] {
        let mut f = fan();
        f[key] = value.clone();
        assert!(
            load(dir.path(), &document(f)).is_err(),
            "accepted {key}={value}"
        );
    }
    for key in ["items", "max_items", "concurrency"] {
        let mut f = fan();
        f.as_object_mut().unwrap().remove(key);
        assert!(
            load(dir.path(), &document(f)).is_err(),
            "accepted missing {key}"
        );
    }
    for path in [
        "flow.input.items()",
        "nodes.missing.output.structured.items",
        "item.parts",
    ] {
        let mut f = fan();
        f["items"] = json!(path);
        assert!(
            load(dir.path(), &document(f)).is_err(),
            "accepted items {path}"
        );
    }
}

#[tokio::test]
async fn independent_empty_collection_has_no_children_sessions_or_turns() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let definition = load(dir.path(), &document(fan())).unwrap();
    let e = engine(&db);
    e.create(
        "empty",
        &definition,
        &json!({"items":[],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let out = e.drive("empty").await.unwrap();
    assert_eq!(out.status, FlowStatus::Succeeded);
    let envelope = out.output.unwrap();
    assert_eq!(envelope.structured, json!([]));
    for component in [
        envelope.usage.input_tokens,
        envelope.usage.output_tokens,
        envelope.usage.cache_read_tokens,
        envelope.usage.cache_write_tokens,
    ] {
        assert_eq!(component, Some(0));
    }
    let store = Store::open_read_only(&db).unwrap();
    let parent = store.nodes("empty").unwrap().remove(0);
    assert!(
        store
            .fan_out_children(&parent.id, parent.attempt)
            .unwrap()
            .is_empty()
    );
    assert!(store.events(None).unwrap().iter().all(|x| !matches!(
        x.kind.as_str(),
        "SessionReady" | "prompt_dispatch" | "FanOutChildStarted"
    )));
    drop(store);
    let before = Store::open_read_only(&db)
        .unwrap()
        .events(None)
        .unwrap()
        .len();
    assert_eq!(
        e.drive("empty").await.unwrap().status,
        FlowStatus::Succeeded
    );
    assert_eq!(
        Store::open_read_only(&db)
            .unwrap()
            .events(None)
            .unwrap()
            .len(),
        before
    );
    e.shutdown().await;
}

#[tokio::test]
async fn independent_dynamic_invalid_items_never_dispatch() {
    for input in [
        json!({"marker":"M"}),
        json!({"items":null,"marker":"M"}),
        json!({"items":{},"marker":"M"}),
        json!({"items":"abc","marker":"M"}),
        json!({"items":[0,1,2,3],"marker":"M"}),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite");
        let definition = load(dir.path(), &document(fan())).unwrap();
        let e = engine(&db);
        e.create(
            "invalid",
            &definition,
            &input,
            &dir.path().join("workspace"),
        )
        .unwrap();
        assert_eq!(e.drive("invalid").await.unwrap().status, FlowStatus::Failed);
        let s = Store::open_read_only(&db).unwrap();
        assert_eq!(s.flows().unwrap().len(), 1);
        assert!(s.events(None).unwrap().iter().all(|x| !matches!(
            x.kind.as_str(),
            "FanOutChildStarted" | "SessionReady" | "prompt_dispatch"
        )));
        drop(s);
        e.shutdown().await;
    }
}

#[tokio::test]
async fn independent_collect_failures_are_ordered_frozen_and_not_reexecuted() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut spec = fan();
    spec["failure_policy"] = json!("collect");
    let definition = load(dir.path(), &document(spec)).unwrap();
    let e = engine(&db);
    e.create(
        "collect",
        &definition,
        &json!({"items":["B","A","B"],"marker":"original"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    // Freeze occurs at create, so deleting the YAML cannot alter runtime routing.
    fs::remove_file(dir.path().join("independent-flow.yaml")).unwrap();
    let result = e.drive("collect").await.unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    let output = result.output.unwrap();
    let entries = output.structured.as_array().unwrap();
    assert_eq!(entries.len(), 3);
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("collect").unwrap().remove(0);
    let children = s.fan_out_children(&parent.id, parent.attempt).unwrap();
    assert_eq!(children.len(), 3);
    for (index, (child, expected)) in children
        .iter()
        .zip(["0:B/original", "1:A/original", "2:B/original"])
        .enumerate()
    {
        assert_eq!(s.flow(child).unwrap().input["prompt"], expected);
        assert_eq!(s.flow(child).unwrap().status, FlowStatus::Failed);
        assert_eq!(entries[index]["stop_reason"], "error");
        assert_eq!(entries[index]["node_id"], "work");
    }
    assert_ne!(children[0], children[2]);
    assert_eq!(output.usage.input_tokens, Some(0));
    let events = s.events(None).unwrap().len();
    drop(s);
    assert_eq!(
        e.drive("collect").await.unwrap().status,
        FlowStatus::Succeeded
    );
    assert_eq!(
        Store::open_read_only(&db)
            .unwrap()
            .events(None)
            .unwrap()
            .len(),
        events
    );
    e.shutdown().await;
}

fn old_rows(path: &Path) -> (Vec<Vec<String>>, Vec<String>) {
    let c = rusqlite::Connection::open(path).unwrap();
    let mut q=c.prepare("SELECT seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,COALESCE(node_instance_id,''),kind,payload FROM event_log ORDER BY seq").unwrap();
    let events = q
        .query_map([], |r| {
            let mut row = vec![r.get::<_, i64>(0)?.to_string()];
            for i in 1..10 {
                row.push(r.get::<_, String>(i)?);
            }
            Ok(row)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let mut q = c
        .prepare("SELECT definition_snapshot,input FROM flow_instances ORDER BY id")
        .unwrap();
    let frozen = q
        .query_map([], |r| {
            Ok(vec![r.get::<_, String>(0)?, r.get::<_, String>(1)?])
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
        .into_iter()
        .flatten()
        .collect();
    (events, frozen)
}
#[tokio::test]
async fn independent_schema6_addition_preserves_schema5_history_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut doc = document(fan());
    let a = doc["nodes"][0].as_object_mut().unwrap();
    a.remove("fan_out");
    a["input"] = json!({"template":"{{flow.input.marker}}"});
    let definition = load(dir.path(), &doc).unwrap();
    legacy_schema::seed_pending(
        &db,
        5,
        &definition,
        "legacy",
        &json!({"marker":"preserve \" bytes\n及JSON"}),
        &dir.path().join("workspace"),
        &[],
    );
    let before = old_rows(&db);
    let original_rows = legacy_schema::rows(&db);
    let original_schema = legacy_schema::schema(&db);
    let s = Store::open(&db).unwrap();
    assert!(acpflow::recovery::scan(&s).is_ok());
    drop(s);
    assert_eq!(before, old_rows(&db));
    let c = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        9
    );
    let after = legacy_schema::rows(&db);
    for (name, rows) in original_rows {
        assert_eq!(after.get(&name), Some(&rows));
    }
    let after_schema = legacy_schema::schema(&db);
    assert!(original_schema.iter().all(|row| after_schema.contains(row)));
}

struct PeerBarrier {
    reader: std::io::BufReader<std::net::TcpStream>,
    writer: std::net::TcpStream,
    hello: Value,
}
impl PeerBarrier {
    async fn accept(listener: &std::net::TcpListener) -> Self {
        let copy = listener.try_clone().unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let (stream, _) = copy.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(15)))
                .unwrap();
            let writer = stream.try_clone().unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            PeerBarrier {
                reader,
                writer,
                hello: serde_json::from_str(&line).unwrap(),
            }
        });
        match tokio::time::timeout(std::time::Duration::from_secs(20), task).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                let _ = std::net::TcpStream::connect(address);
                panic!("independent peer accept watchdog expired");
            }
        }
    }
    fn command(&mut self, command: Value) {
        use std::io::Write;
        writeln!(self.writer, "{}", command).unwrap();
        self.writer.flush().unwrap();
    }
    async fn event(self) -> (Self, Value) {
        tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let mut this = self;
            let mut line = String::new();
            this.reader.read_line(&mut line).unwrap();
            let value = serde_json::from_str(&line).unwrap();
            (this, value)
        })
        .await
        .unwrap()
    }
}
fn peer_definition(dir: &Path, port: u16, concurrency: usize, retries: u32) -> LoadedDefinition {
    let mut doc = document(fan());
    doc["runtimes"]["r"]["command"] = json!(if cfg!(windows) { "python" } else { "python3" });
    doc["runtimes"]["r"]["args"] = json!([
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/support/verify_m2_fan_out_peer.py")
            .to_str()
            .unwrap(),
        port.to_string()
    ]);
    doc["nodes"][0]["fan_out"]["concurrency"] = json!(concurrency);
    doc["nodes"][0]["limits"] =
        json!({"timeout":"30s","retry":{"max_attempts":retries,"backoff":"exponential"}});
    load(dir, &doc).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_wire_barriers_prove_concurrency_identity_and_order() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 2, 1);
    let e = engine(&db);
    e.create(
        "barriers",
        &definition,
        &json!({"items":["B","A","B"],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("barriers").await });
    let mut a = PeerBarrier::accept(&listener).await;
    let mut b = PeerBarrier::accept(&listener).await;
    assert_ne!(a.hello["session"], b.hello["session"]);
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("barriers").unwrap().remove(0);
    assert_eq!(s.fan_out_children(&parent.id, 1).unwrap().len(), 2);
    drop(s);
    // Both prompts are held by independent sockets. Release index1 first.
    if a.hello["prompt"].as_str().unwrap().starts_with("0:") {
        std::mem::swap(&mut a, &mut b);
    }
    a.command(json!({"op":"success","input":13,"output":2}));
    let mut c = PeerBarrier::accept(&listener).await;
    assert!(c.hello["prompt"].as_str().unwrap().starts_with("2:"));
    assert_ne!(b.hello["session"], c.hello["session"]);
    c.command(json!({"op":"success","input":17,"output":3}));
    b.command(json!({"op":"success","input":11,"output":1}));
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(out.status, FlowStatus::Succeeded);
    let output = out.output.unwrap();
    for (entry, expected) in output
        .structured
        .as_array()
        .unwrap()
        .iter()
        .zip(["0:B/M", "1:A/M", "2:B/M"])
    {
        assert_eq!(entry["text"], expected);
    }
    assert_eq!(output.usage.input_tokens, Some(0));
    let s = Store::open_read_only(&db).unwrap();
    let events = s.events(None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        3
    );
    let child_ids = s.fan_out_children(&parent.id, 1).unwrap();
    let sum: u64 = child_ids
        .iter()
        .map(|id| {
            s.nodes(id).unwrap()[0]
                .output_envelope
                .as_ref()
                .unwrap()
                .usage
                .input_tokens
                .unwrap()
        })
        .sum();
    assert_eq!(sum, 41);
    drop(s);
    e.shutdown().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_fail_fast_holds_parent_until_cancel_ack_and_process_reap() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 2, 1);
    let evidence = Arc::new(std::sync::Mutex::new(Vec::<acpflow::event::Event>::new()));
    let record = evidence.clone();
    let e = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            record.lock().unwrap().push(event.clone());
            Ok(())
        }),
    );
    e.create(
        "failfast",
        &definition,
        &json!({"items":["bad","blocked","never"],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("failfast").await });
    let mut a = PeerBarrier::accept(&listener).await;
    let mut b = PeerBarrier::accept(&listener).await;
    if !a.hello["prompt"].as_str().unwrap().starts_with("0:") {
        std::mem::swap(&mut a, &mut b);
    }
    a.command(json!({"op":"fail"}));
    let (mut b, event) = b.event().await;
    assert_eq!(event["kind"], "cancel_seen");
    assert!(
        !task.is_finished(),
        "parent completed before sibling acknowledged cancellation"
    );
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("failfast").unwrap().remove(0);
    assert_eq!(s.fan_out_children(&parent.id, 1).unwrap().len(), 2);
    drop(s);
    b.command(json!({"op":"cancel_ack"}));
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(out.status, FlowStatus::Failed);
    let events = evidence.lock().unwrap().clone();
    let failed = events
        .iter()
        .position(|x| {
            x.kind == "NodeFailed" && x.node_instance_id.as_deref() == Some(parent.id.as_str())
        })
        .unwrap();
    let cancelled_flow = Store::open_read_only(&db)
        .unwrap()
        .fan_out_children(&parent.id, 1)
        .unwrap()[1]
        .clone();
    assert!(
        events[..failed]
            .iter()
            .any(|x| x.kind == "process_exit" && x.flow_instance_id == cancelled_flow),
        "parent failure committed before cancelled sibling was physically reaped"
    );
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_dropped_driver_reopens_same_children_and_counts_new_turns() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 2, 1);
    let e = engine(&db);
    e.create(
        "resume",
        &definition,
        &json!({"items":["A","B","C"],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let first = tokio::spawn(async move { runner.drive("resume").await });
    let old_a = PeerBarrier::accept(&listener).await;
    let old_b = PeerBarrier::accept(&listener).await;
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("resume").unwrap().remove(0);
    let old_ids = s.fan_out_children(&parent.id, 1).unwrap();
    let snapshot = parent.input_snapshot.clone();
    drop(s);
    first.abort();
    assert!(matches!(first.await, Err(error) if error.is_cancelled()));
    e.shutdown().await;
    drop(e);
    drop(old_a);
    drop(old_b);
    let reopened = engine(&db);
    let runner = reopened.clone();
    let second = tokio::spawn(async move { runner.drive("resume").await });
    let mut a = PeerBarrier::accept(&listener).await;
    let mut b = PeerBarrier::accept(&listener).await;
    a.command(json!({"op":"success"}));
    b.command(json!({"op":"success"}));
    let mut c = PeerBarrier::accept(&listener).await;
    c.command(json!({"op":"success"}));
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(20), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    let after = s.node(&parent.id).unwrap();
    assert_eq!(after.attempt, 1);
    assert_eq!(after.input_snapshot, snapshot);
    let ids = s.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(&ids[..2], old_ids.as_slice());
    let events = s.events(None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        5
    );
    for id in &ids[..2] {
        let child = s.nodes(id).unwrap().remove(0);
        assert_eq!(child.attempt, 1);
        let turns: std::collections::BTreeSet<_> = events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch" && x.flow_instance_id == *id)
            .map(|x| x.payload["turn_id"].to_string())
            .collect();
        assert_eq!(turns.len(), 2, "each real redispatch needs its own turn");
        assert_eq!(
            child.output_envelope.unwrap().usage.input_tokens,
            None,
            "unreported abandoned turn must remain unknown"
        );
    }
    let totals = s.flow_metering("resume").unwrap();
    assert_eq!(totals.turns, 5);
    assert_eq!(totals.input_tokens.known_sum, 33);
    assert_eq!(totals.input_tokens.unknown_turns, 2);
    assert!(!totals.input_tokens.complete);
    let parent_totals = s.fan_out_metering(&parent.id, 1).unwrap();
    assert_eq!(parent_totals.turns, 5);
    assert_eq!(parent_totals.input_tokens.known_sum, 33);
    drop(s);
    reopened.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_parent_retry_rebuilds_entire_frozen_collection() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 1, 2);
    let e = engine(&db);
    e.create(
        "retry",
        &definition,
        &json!({"items":["A","B","C"],"marker":"frozen"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("retry").await });
    let mut first = PeerBarrier::accept(&listener).await;
    assert_eq!(first.hello["prompt"], "0:A/frozen");
    first.command(json!({"op":"fail"}));
    for expected in ["0:A/frozen", "1:B/frozen", "2:C/frozen"] {
        let mut peer = PeerBarrier::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        peer.command(json!({"op":"success"}));
    }
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(20), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("retry").unwrap().remove(0);
    assert_eq!(parent.attempt, 2);
    let old = s.fan_out_children(&parent.id, 1).unwrap();
    let new = s.fan_out_children(&parent.id, 2).unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(new.len(), 3);
    assert!(new.iter().all(|id| !old.contains(id)));
    assert_eq!(
        s.events(None)
            .unwrap()
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        4
    );
    assert_eq!(s.flow(&old[0]).unwrap().status, FlowStatus::Failed);
    let totals = s.flow_metering("retry").unwrap();
    assert_eq!(totals.turns, 4);
    assert_eq!(totals.input_tokens.known_sum, 33);
    assert_eq!(totals.input_tokens.unknown_turns, 1);
    assert_eq!(s.fan_out_metering(&parent.id, 1).unwrap().turns, 1);
    assert_eq!(s.fan_out_metering(&parent.id, 2).unwrap().turns, 3);
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cli_strong_kill_resumes_completed_children_without_redispatch() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 2, 1);
    let input = dir.path().join("input.json");
    fs::write(
        &input,
        serde_json::to_vec(&json!({"items":["A","B","C"],"marker":"M"})).unwrap(),
    )
    .unwrap();
    let executable = env!("CARGO_BIN_EXE_acpflow");
    let mut process = tokio::process::Command::new(executable)
        .arg("run")
        .arg(dir.path().join("independent-flow.yaml"))
        .arg("--input")
        .arg(&input)
        .arg("--db")
        .arg(&db)
        .arg("--id")
        .arg("killed")
        .arg("--workspace")
        .arg(dir.path().join("workspace"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut a = PeerBarrier::accept(&listener).await;
    let mut b = PeerBarrier::accept(&listener).await;
    if !a.hello["prompt"].as_str().unwrap().starts_with("0:") {
        std::mem::swap(&mut a, &mut b);
    }
    a.command(json!({"op":"success"}));
    let c = PeerBarrier::accept(&listener).await;
    assert!(c.hello["prompt"].as_str().unwrap().starts_with("2:"));
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("killed").unwrap().remove(0);
    let ids = s.fan_out_children(&parent.id, 1).unwrap();
    let completed = s
        .nodes(&ids[0])
        .unwrap()
        .remove(0)
        .output_envelope
        .unwrap()
        .as_value()
        .unwrap();
    let snapshot = parent.input_snapshot.clone();
    drop(s);
    // Actual OS forced kill, confirmed only after durable completion and a new
    // blocked child dispatch. No timing guess or graceful cancel is involved.
    process.start_kill().unwrap();
    process.wait().await.unwrap();
    drop(a);
    drop(b);
    drop(c);
    let mut resumed = tokio::process::Command::new(executable)
        .arg("resume")
        .arg("--db")
        .arg(&db)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut b = PeerBarrier::accept(&listener).await;
    let mut c = PeerBarrier::accept(&listener).await;
    assert!(!b.hello["prompt"].as_str().unwrap().starts_with("0:"));
    assert!(!c.hello["prompt"].as_str().unwrap().starts_with("0:"));
    b.command(json!({"op":"success"}));
    c.command(json!({"op":"success"}));
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(20), resumed.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(s.flow("killed").unwrap().status, FlowStatus::Succeeded);
    assert_eq!(s.node(&parent.id).unwrap().input_snapshot, snapshot);
    assert_eq!(s.fan_out_children(&parent.id, 1).unwrap(), ids);
    assert_eq!(
        s.nodes(&ids[0]).unwrap()[0]
            .output_envelope
            .as_ref()
            .unwrap()
            .as_value()
            .unwrap(),
        completed
    );
    let events = s.events(None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch" && x.flow_instance_id == ids[0])
            .count(),
        1
    );
    for id in &ids[1..] {
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "prompt_dispatch" && x.flow_instance_id == *id)
                .count(),
            2
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cli_permission_wait_decide_and_resume_cross_process() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 1, 1);
    let path = dir.path().join("independent-flow.yaml");
    let mut doc: Value = serde_yaml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    doc["nodes"][0]["permission"] = json!("require_approval");
    fs::write(&path, serde_yaml::to_string(&doc).unwrap()).unwrap();
    let input = dir.path().join("input.json");
    fs::write(
        &input,
        serde_json::to_vec(&json!({"items":["A"],"marker":"M"})).unwrap(),
    )
    .unwrap();
    let executable = env!("CARGO_BIN_EXE_acpflow");
    let mut run = tokio::process::Command::new(executable)
        .arg("run")
        .arg(&path)
        .arg("--input")
        .arg(&input)
        .arg("--db")
        .arg(&db)
        .arg("--id")
        .arg("approval-parent")
        .arg("--workspace")
        .arg(dir.path().join("workspace"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut peer = PeerBarrier::accept(&listener).await;
    peer.command(json!({"op":"permission"}));
    let mut peer = peer;
    loop {
        let (next, event) = peer.event().await;
        peer = next;
        if event["kind"] == "cancel_seen" {
            break;
        }
        assert_eq!(event["kind"], "permission_reply");
    }
    peer.command(json!({"op":"cancel_ack"}));
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(20), run.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(
        s.flow("approval-parent").unwrap().status,
        FlowStatus::WaitingHuman
    );
    let parent = s.nodes("approval-parent").unwrap().remove(0);
    let ids = s.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(ids.len(), 1);
    let requests = s.pending_approvals(Some(&ids[0])).unwrap();
    let root_requests = s.pending_approvals(Some("approval-parent")).unwrap();
    assert_eq!(root_requests.len(), 1);
    assert_eq!(root_requests[0].request_id, requests[0].request_id);
    assert_eq!(root_requests[0].flow_instance_id, ids[0]);
    assert!(
        s.pending_approvals(Some("unrelated-root"))
            .unwrap()
            .is_empty()
    );
    assert_eq!(requests.len(), 1);
    let node = requests[0].node_instance_id.clone();
    let request = requests[0].request_id.clone();
    let snapshot = s.node(&node).unwrap().input_snapshot;
    drop(s);
    drop(peer);
    let child_dispatch = engine(&db);
    assert!(
        matches!(
            child_dispatch.drive(&ids[0]).await,
            Err(acpflow::Error::Transition)
        ),
        "public drive must not bypass the fan_out coordinator"
    );
    child_dispatch.shutdown().await;
    drop(child_dispatch);
    let decide = tokio::process::Command::new(executable)
        .arg("decide")
        .arg("--db")
        .arg(&db)
        .arg("--node")
        .arg(&node)
        .arg("--request")
        .arg(&request)
        .arg("--approve")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .unwrap();
    assert!(decide.success());
    let mut resumed = tokio::process::Command::new(executable)
        .arg("resume")
        .arg("--db")
        .arg(&db)
        .arg("--id")
        .arg("approval-parent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut peer = PeerBarrier::accept(&listener).await;
    // Request the exact same tool permission again: the committed decision
    // must authorize this new turn without creating another human request.
    peer.command(json!({"op":"permission"}));
    let (mut peer, reply) = peer.event().await;
    assert_eq!(reply["kind"], "permission_reply");
    peer.command(json!({"op":"success","input":19,"output":4}));
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(20), resumed.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(
        s.flow("approval-parent").unwrap().status,
        FlowStatus::Succeeded
    );
    assert_eq!(s.node(&node).unwrap().attempt, 1);
    assert_eq!(s.node(&node).unwrap().input_snapshot, snapshot);
    assert_eq!(s.fan_out_children(&parent.id, 1).unwrap(), ids);
    let events = s.events(None).unwrap();
    assert_eq!(
        events.iter().filter(|x| x.kind == "HumanRequested").count(),
        1
    );
    assert_eq!(events.iter().filter(|x| x.kind == "HumanInput").count(), 1);
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        2
    );
    let totals = s.flow_metering("approval-parent").unwrap();
    assert_eq!(totals.turns, 2);
    assert_eq!(totals.input_tokens.known_sum, 24);
    assert!(totals.input_tokens.complete);
    assert!(!totals.cache_read_tokens.complete);
    assert_eq!(totals.cache_read_tokens.unknown_turns, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_external_cancel_stops_unstarted_children_and_waits_for_reaping() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 2, 1);
    let e = engine(&db);
    e.create(
        "cancel",
        &definition,
        &json!({"items":["A","B","C"],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("cancel").await });
    let a = PeerBarrier::accept(&listener).await;
    let b = PeerBarrier::accept(&listener).await;
    e.cancel("cancel").unwrap();
    let (mut a, event) = a.event().await;
    assert_eq!(event["kind"], "cancel_seen");
    let (mut b, event) = b.event().await;
    assert_eq!(event["kind"], "cancel_seen");
    assert!(
        !task.is_finished(),
        "cancelled drive returned before in-flight cancellation acknowledged"
    );
    a.command(json!({"op":"cancel_ack"}));
    b.command(json!({"op":"cancel_ack"}));
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(20), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .status,
        FlowStatus::Cancelled
    );
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("cancel").unwrap().remove(0);
    let children = s.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(children.len(), 2);
    let events = s.events(None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        2
    );
    assert!(
        !events.iter().any(|x| x.kind == "NodeComplete"
            && x.node_instance_id.as_deref() == Some(parent.id.as_str()))
    );
    for child in &children {
        assert_eq!(s.flow(child).unwrap().status, FlowStatus::Cancelled);
        assert!(
            events
                .iter()
                .any(|x| x.kind == "process_exit" && x.flow_instance_id == *child)
        );
    }
    let totals = s.flow_metering("cancel").unwrap();
    assert_eq!(totals.turns, 2);
    assert_eq!(totals.input_tokens.known_sum, 10);
    drop(s);
    assert_eq!(
        e.drive("cancel").await.unwrap().status,
        FlowStatus::Cancelled
    );
    e.shutdown().await;
}

#[tokio::test]
async fn independent_linkage_deletion_is_corrupt_and_never_silently_recreated() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut spec = fan();
    spec["failure_policy"] = json!("collect");
    let definition = load(dir.path(), &document(spec)).unwrap();
    let e = engine(&db);
    e.create(
        "corrupt",
        &definition,
        &json!({"items":["A"],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("corrupt").await.unwrap().status,
        FlowStatus::Succeeded
    );
    e.shutdown().await;
    drop(e);
    let before = old_rows(&db);
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute("DELETE FROM fan_out_children", []).unwrap();
    drop(c);
    let s = Store::open(&db).unwrap();
    assert!(matches!(
        acpflow::recovery::scan(&s),
        Err(acpflow::Error::Corrupt)
    ));
    drop(s);
    assert_eq!(old_rows(&db), before);
    let c = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        c.query_row("SELECT COUNT(*) FROM fan_out_children", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn independent_schema6_failed_migration_rolls_back_added_table_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut doc = document(fan());
    doc["nodes"][0].as_object_mut().unwrap().remove("fan_out");
    doc["nodes"][0]["input"] = json!({"template":"{{flow.input.marker}}"});
    let definition = load(dir.path(), &doc).unwrap();
    legacy_schema::seed_pending(
        &db,
        5,
        &definition,
        "legacy-rollback",
        &json!({"marker":"old bytes"}),
        &dir.path().join("workspace"),
        &[],
    );
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("CREATE TABLE fan_out_failures(sentinel TEXT);")
        .unwrap();
    drop(c);
    let before = old_rows(&db);
    let original_rows = legacy_schema::rows(&db);
    let original_schema = legacy_schema::schema(&db);
    let rejected = Store::open(&db);
    assert!(rejected.is_err());
    assert!(matches!(rejected, Err(acpflow::Error::Storage)));
    assert_eq!(old_rows(&db), before);
    assert_eq!(legacy_schema::rows(&db), original_rows);
    assert_eq!(legacy_schema::schema(&db), original_schema);
    let c = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        5
    );
    assert_eq!(
        c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='fan_out_children'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn independent_completed_parent_stays_succeeded_after_late_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let definition = load(dir.path(), &document(fan())).unwrap();
    let e = engine(&db);
    e.create(
        "done-before-cancel",
        &definition,
        &json!({"items":[],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("done-before-cancel").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let before = Store::open_read_only(&db)
        .unwrap()
        .nodes("done-before-cancel")
        .unwrap()[0]
        .output_envelope
        .as_ref()
        .unwrap()
        .as_value()
        .unwrap();
    e.cancel("done-before-cancel").unwrap();
    assert_eq!(
        e.drive("done-before-cancel").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(
        s.nodes("done-before-cancel").unwrap()[0]
            .output_envelope
            .as_ref()
            .unwrap()
            .as_value()
            .unwrap(),
        before
    );
    drop(s);
    e.shutdown().await;
}

#[tokio::test]
async fn independent_failure_latch_tampering_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let definition = load(dir.path(), &document(fan())).unwrap();
    let e = engine(&db);
    e.create(
        "failed-latch",
        &definition,
        &json!({"items":["A"],"marker":"M"}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("failed-latch").await.unwrap().status,
        FlowStatus::Failed
    );
    e.shutdown().await;
    drop(e);
    let before = old_rows(&db);
    let c = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        c.execute(
            "UPDATE fan_out_failures SET error_class='permanent' WHERE error_class='transient'",
            []
        )
        .unwrap(),
        1
    );
    drop(c);
    let s = Store::open(&db).unwrap();
    assert!(matches!(
        acpflow::recovery::scan(&s),
        Err(acpflow::Error::Corrupt)
    ));
    drop(s);
    assert_eq!(old_rows(&db), before);
}

/// Environment qualification declared in the frozen plan: retained real schema5
/// historical fixtures are local evidence, never checked into the repository.
/// Run explicitly with --ignored --exact and ACPFLOW_VERIFY_HISTORY_ROOT set.
#[test]
#[ignore = "requires retained schema5 real-runtime history, copied read-only from ACPFLOW_VERIFY_HISTORY_ROOT"]
fn independent_retained_schema5_real_history_migrates_without_byte_changes() {
    use sha2::{Digest, Sha256};
    let root = std::env::var_os("ACPFLOW_VERIFY_HISTORY_ROOT")
        .expect("declare retained history root before this qualified test");
    for fixture in [
        "m2-12-real-code-progress04",
        "m2-12-real-approval-progress04",
        "m2-12-real-scenario-progress04",
    ] {
        let original = Path::new(&root).join(fixture).join("state.db");
        let bytes = fs::read(&original).unwrap();
        let original_hash = Sha256::digest(&bytes);
        let c = rusqlite::Connection::open_with_flags(
            &original,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            5,
            "fixture must be authentic old schema5"
        );
        assert!(
            c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get::<_, i64>(0))
                .unwrap()
                > 0
        );
        drop(c);
        // Retained databases have no pending WAL records; copy only the durable
        // database and verify this prerequisite, never open the original RW.
        let wal = original.with_file_name("state.db-wal");
        assert!(!wal.exists() || fs::metadata(wal).unwrap().len() == 0);
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("history.db");
        fs::write(&copy, &bytes).unwrap();
        let before = old_rows(&copy);
        let s = Store::open(&copy).unwrap();
        assert!(acpflow::recovery::scan(&s).is_ok());
        drop(s);
        assert_eq!(
            old_rows(&copy),
            before,
            "historical raw event columns/frozen definition/input changed for {fixture}"
        );
        assert_eq!(
            Sha256::digest(fs::read(&original).unwrap()),
            original_hash,
            "original retained DB was modified"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_committed_checkpoints_resume_without_duplicate_dispatch() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    for checkpoint in ["batch-frozen", "children-terminal", "parent-complete"] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let definition = peer_definition(dir.path(), listener.local_addr().unwrap().port(), 2, 1);
        let fired = Arc::new(AtomicBool::new(false));
        let observed = fired.clone();
        let child_ends = AtomicUsize::new(0);
        let e = Engine::new(
            Store::open(&db).unwrap(),
            Arc::new(move |event| {
                let at = match checkpoint {
                    "batch-frozen" => {
                        event.kind == "NodeStart" && event.flow_instance_id == "checkpoint"
                    }
                    "children-terminal" => {
                        event.kind == "EdgeSelected"
                            && event.flow_instance_id != "checkpoint"
                            && child_ends.fetch_add(1, Ordering::SeqCst) == 1
                    }
                    "parent-complete" => {
                        event.kind == "NodeComplete" && event.flow_instance_id == "checkpoint"
                    }
                    _ => false,
                };
                if at && !observed.swap(true, Ordering::SeqCst) {
                    return Err(acpflow::Error::Storage);
                }
                Ok(())
            }),
        );
        e.create(
            "checkpoint",
            &definition,
            &json!({"items":["A","B"],"marker":"M"}),
            &dir.path().join("workspace"),
        )
        .unwrap();
        let runner = e.clone();
        let task = tokio::spawn(async move { runner.drive("checkpoint").await });
        if checkpoint != "batch-frozen" {
            let mut a = PeerBarrier::accept(&listener).await;
            let mut b = PeerBarrier::accept(&listener).await;
            a.command(json!({"op":"success"}));
            b.command(json!({"op":"success"}));
        }
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(20), task)
                .await
                .unwrap()
                .unwrap(),
            Err(acpflow::Error::Storage)
        ));
        assert!(fired.load(Ordering::SeqCst));
        e.shutdown().await;
        drop(e);
        let s = Store::open_read_only(&db).unwrap();
        let parent = s.nodes("checkpoint").unwrap().remove(0);
        let snapshot = parent.input_snapshot.clone();
        drop(s);
        let reopened = engine(&db);
        let runner = reopened.clone();
        let task = tokio::spawn(async move { runner.drive("checkpoint").await });
        if checkpoint == "batch-frozen" {
            let mut a = PeerBarrier::accept(&listener).await;
            let mut b = PeerBarrier::accept(&listener).await;
            a.command(json!({"op":"success"}));
            b.command(json!({"op":"success"}));
        }
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(20), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .status,
            FlowStatus::Succeeded
        );
        let s = Store::open_read_only(&db).unwrap();
        assert_eq!(s.node(&parent.id).unwrap().input_snapshot, snapshot);
        let events = s.events(None).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "prompt_dispatch")
                .count(),
            2,
            "redispatch at {checkpoint}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "NodeComplete" && x.flow_instance_id == "checkpoint")
                .count(),
            1
        );
        assert_eq!(s.flow_metering("checkpoint").unwrap().turns, 2);
        drop(s);
        reopened.shutdown().await;
    }
}
