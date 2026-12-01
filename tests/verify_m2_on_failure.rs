//! Independent v0.6 handler checks; developer routing tests are not imported.
//! Vault integration maintenance changes only the two secret-source fixtures.
use acpflow::{
    definition::LoadedDefinition,
    engine::Engine,
    envelope::Envelope,
    event, recovery,
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn agent(id: &str) -> Value {
    json!({"id":id,"type":"agent","runtime":"unused","input":{"template":"constant"},"output_contract":{"structured":"none"},"limits":{"timeout":"30s","retry":{"max_attempts":1}}})
}
fn code(id: &str, body: &str) -> Value {
    json!({"id":id,"type":"code","input":{"source":"flow.input"},"code":body,"limits":{"timeout_ms":500}})
}
fn doc(policy: Value) -> Value {
    let mut a = agent("a");
    a["on_failure"] = policy;
    json!({"acpflow_version":"1","flow":{"id":"independent-handler","contract_version":"1"},
        "runtimes":{"unused":{"command":"independent-not-started"}},"nodes":[a],
        "edges":[{"id":"begin","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]})
}
fn load(dir: &Path, value: &Value) -> acpflow::Result<LoadedDefinition> {
    let p = dir.join("flow.json");
    std::fs::write(&p, value.to_string()).unwrap();
    LoadedDefinition::load(&p)
}
fn fallback() -> Value {
    json!({"default_output":{"structured":{"ok":false,"n":1}}})
}
struct Case {
    _dir: tempfile::TempDir,
    db: PathBuf,
    store: Store,
    node: String,
}
impl Case {
    fn new(value: Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let definition = load(dir.path(), &value).unwrap();
        let db = dir.path().join("state.db");
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow("flow", &definition, &json!({}), dir.path())
            .unwrap();
        let node = store.nodes("flow").unwrap().remove(0).id;
        Self {
            _dir: dir,
            db,
            store,
            node,
        }
    }
    fn fail(&mut self, class: ErrorClass) {
        self.store.start_node(&self.node, "{}").unwrap();
        self.store
            .fail_node(&self.node, class, "independent_failure")
            .unwrap();
    }
}
fn complete(store: &mut Store, id: &str, value: Value) {
    store.start_node(id, "{}").unwrap();
    let n = store.node(id).unwrap();
    let output:Envelope=serde_json::from_value(json!({"envelope_version":"1","node_id":n.node_id,"attempt":n.attempt,"reattempted":n.attempt>1,"text":"","stop_reason":"end_turn","structured":value,"structured_provenance":null,"artifacts":[],"usage":{"input_tokens":null,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null},"events_ref":"eventlog://independent","started_at":"start","finished_at":"finish"})).unwrap();
    store.complete_node(id, &output).unwrap();
}

#[test]
fn independent_default_resolves_once_preserving_physical_failure_and_sources() {
    let mut d = doc(fallback());
    d["flow"]["outputs"] = json!([{"name":"answer","from":"nodes.a.output.structured.ok"},{"name":"class","from":"nodes.a.output.error_class"}]);
    let mut c = Case::new(d);
    c.fail(ErrorClass::Permanent);
    let raw = c
        .store
        .node(&c.node)
        .unwrap()
        .raw_output_envelope()
        .unwrap()
        .to_owned();
    let hash = event::digest(raw.as_bytes());
    assert!(c.store.resolve_failure(&c.node, &[]).unwrap());
    assert_eq!(c.store.flow("flow").unwrap().status, FlowStatus::Succeeded);
    let physical = c.store.node(&c.node).unwrap();
    assert_eq!(physical.status, NodeStatus::Failed);
    assert_eq!(physical.raw_output_envelope(), Some(raw.as_str()));
    let resolution = c.store.failure_resolution(&c.node).unwrap().unwrap();
    assert_eq!(resolution.original_output_hash, hash);
    let effective: Value =
        serde_json::from_str(resolution.effective_envelope.as_deref().unwrap()).unwrap();
    assert_eq!(effective["structured_provenance"], "degraded");
    assert_eq!(effective["stop_reason"], "error");
    let output = c.store.flow_output("flow").unwrap().unwrap();
    assert_eq!(
        output.structured,
        json!({"answer":false,"class":"permanent"})
    );
    let count = c.store.events(Some("flow")).unwrap().len();
    assert!(c.store.resolve_failure(&c.node, &[]).unwrap());
    assert_eq!(c.store.events(Some("flow")).unwrap().len(), count);
    assert!(recovery::scan(&c.store).is_ok());
}

#[test]
fn independent_route_cannot_be_a_success_output_but_compensation_can_read_failure() {
    for reference_failed in [false, true] {
        let mut d = doc(json!({"route":"repair"}));
        d["nodes"].as_array_mut().unwrap().push(agent("repair"));
        d["nodes"][1]["input"]["template"] = json!("{{nodes.a.output.error_class}}");
        d["edges"].as_array_mut().unwrap().extend([
            json!({"id":"repair","from":"a","to":"repair"}),
            json!({"id":"repaired","from":"repair","to":"end"}),
        ]);
        d["flow"]["outputs"] = json!([{"name":"value","from":if reference_failed{"nodes.a.output.structured"}else{"nodes.repair.output.structured"}}]);
        let mut c = Case::new(d);
        c.fail(ErrorClass::Permanent);
        assert!(c.store.resolve_failure(&c.node, &[]).unwrap());
        assert!(
            c.store
                .failure_resolution(&c.node)
                .unwrap()
                .unwrap()
                .effective_envelope
                .is_none()
        );
        let next = c.store.flow("flow").unwrap().current_node_ids[0].clone();
        assert_eq!(
            c.store.node(&c.node).unwrap().error_class,
            Some(ErrorClass::Permanent)
        );
        complete(&mut c.store, &next, json!(7));
        c.store.advance(&next, "end", json!({})).unwrap();
        assert_eq!(
            c.store.flow("flow").unwrap().status,
            if reference_failed {
                FlowStatus::Failed
            } else {
                FlowStatus::Succeeded
            }
        );
        assert!(recovery::scan(&c.store).is_ok());
    }
}

#[test]
fn independent_retry_precedes_handler_and_keeps_previous_failure_fact() {
    let mut d = doc(fallback());
    d["nodes"][0]["limits"]["retry"] = json!({"max_attempts":2});
    let mut c = Case::new(d);
    c.fail(ErrorClass::Transient);
    assert!(matches!(
        c.store.resolve_failure(&c.node, &[]),
        Err(acpflow::Error::Transition)
    ));
    assert!(c.store.failure_resolution(&c.node).unwrap().is_none());
    let first = c
        .store
        .node(&c.node)
        .unwrap()
        .raw_output_envelope()
        .unwrap()
        .to_owned();
    c.store.retry_node(&c.node, 2).unwrap();
    c.fail(ErrorClass::Transient);
    assert!(c.store.resolve_failure(&c.node, &[]).unwrap());
    let connection = rusqlite::Connection::open(&c.db).unwrap();
    let old: String = connection
        .query_row(
            "SELECT envelope FROM node_failure_facts WHERE node_instance_id=?1 AND attempt=1",
            [&c.node],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old, first);
    assert_eq!(c.store.node(&c.node).unwrap().attempt, 2);
    assert_eq!(
        c.store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "NodeFailureDefaulted")
            .count(),
        1
    );
    assert!(recovery::scan(&c.store).is_ok());
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_resolution_event_cursor_and_terminal_roll_back_together() {
    let mut c = Case::new(doc(fallback()));
    c.fail(ErrorClass::Permanent);
    let before = c.store.events(Some("flow")).unwrap().len();
    let called = Arc::new(AtomicUsize::new(0));
    let capture = called.clone();
    c.store.before_projection(move|tx|{capture.fetch_add(1,Ordering::SeqCst);tx.execute_batch("CREATE TEMP TRIGGER independent_abort_resolution BEFORE INSERT ON failure_resolutions BEGIN SELECT RAISE(ABORT,'independent rollback'); END;").unwrap();});
    assert!(matches!(
        c.store.resolve_failure(&c.node, &[]),
        Err(acpflow::Error::Storage)
    ));
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert_eq!(c.store.events(Some("flow")).unwrap().len(), before);
    assert!(c.store.failure_resolution(&c.node).unwrap().is_none());
    assert_eq!(
        c.store.flow("flow").unwrap().current_node_ids,
        vec![c.node.clone()]
    );
    assert_eq!(c.store.node(&c.node).unwrap().status, NodeStatus::Failed);
    drop(c.store);
    let mut reopened = Store::open(&c.db).unwrap();
    assert!(reopened.resolve_failure(&c.node, &[]).unwrap());
    assert!(recovery::scan(&reopened).is_ok());
}

#[test]
fn independent_cancel_two_orders_never_dispatch_or_turn_cancel_into_default_success() {
    for first in [false, true] {
        let mut d = doc(fallback());
        d["nodes"].as_array_mut().unwrap().push(agent("next"));
        d["edges"][1]["to"] = json!("next");
        d["edges"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"end","from":"next","to":"end"}));
        let mut c = Case::new(d);
        c.fail(ErrorClass::Permanent);
        if first {
            c.store
                .terminate("flow", FlowStatus::Cancelled, "external_cancel")
                .unwrap();
        } else {
            c.store.resolve_failure(&c.node, &[]).unwrap();
        }
        if !first {
            c.store
                .terminate("flow", FlowStatus::Cancelled, "external_cancel")
                .unwrap();
        } else {
            c.store.resolve_failure(&c.node, &[]).unwrap();
        }
        assert_eq!(c.store.flow("flow").unwrap().status, FlowStatus::Cancelled);
        assert_eq!(
            c.store.failure_resolution(&c.node).unwrap().is_some(),
            !first
        );
        assert!(c.store.flow_output("flow").unwrap().is_none());
        assert_eq!(
            c.store
                .events(Some("flow"))
                .unwrap()
                .iter()
                .filter(|e| e.kind == "prompt_dispatch")
                .count(),
            0
        );
        assert!(recovery::scan(&c.store).is_ok());
    }
}

#[test]
fn independent_resolution_and_old_fact_tampering_never_self_heal() {
    for sql in [
        "DELETE FROM failure_resolutions",
        "UPDATE failure_resolutions SET original_output_hash='wrong'",
        "UPDATE failure_resolutions SET effective_hash='wrong'",
        "UPDATE failure_resolutions SET effective_envelope=json_set(effective_envelope,'$.structured.n',99)",
        "UPDATE failure_resolutions SET failed_event_id='flow:start'",
        "UPDATE failure_resolutions SET edge_id='bad'",
        "UPDATE node_failure_facts SET envelope_hash='wrong'",
    ] {
        let mut c = Case::new(doc(fallback()));
        c.fail(ErrorClass::Permanent);
        c.store.resolve_failure(&c.node, &[]).unwrap();
        let connection = rusqlite::Connection::open(&c.db).unwrap();
        connection.execute_batch(sql).unwrap();
        assert!(
            matches!(
                c.store.failure_resolution(&c.node),
                Err(acpflow::Error::Corrupt)
            ),
            "accepted {sql}"
        );
        assert!(matches!(
            c.store.resolve_failure(&c.node, &[]),
            Err(acpflow::Error::Corrupt)
        ));
        assert!(matches!(
            recovery::scan(&c.store),
            Err(acpflow::Error::Corrupt)
        ));
    }
}

#[test]
fn independent_static_failure_edges_are_not_normal_and_invalid_graphs_reject() {
    let dir = tempfile::tempdir().unwrap();
    let mut good = doc(json!({"route":"repair"}));
    good["nodes"].as_array_mut().unwrap().push(agent("repair"));
    good["edges"].as_array_mut().unwrap().extend([
        json!({"id":"repair","from":"a","to":"repair"}),
        json!({"id":"repaired","from":"repair","to":"end"}),
    ]);
    assert!(load(dir.path(), &good).is_ok());
    for choice in 0..5 {
        let mut bad = good.clone();
        match choice {
            0 => bad["nodes"][0]["on_failure"]["route"] = json!("unknown"),
            1 => bad["edges"][2]["when"] = json!("true == true"),
            2 => bad["edges"][2]["from"] = json!("repair"),
            3 => bad["edges"][3]["to"] = json!("a"),
            _ => {
                bad["nodes"][0]["on_failure"] =
                    json!({"route":"repair","default_output":{"structured":0}})
            }
        }
        assert!(load(dir.path(), &bad).is_err(), "choice {choice}");
    }
}

#[test]
fn independent_known_secret_in_static_default_is_not_committed() {
    let mut c = Case::new(doc(
        json!({"default_output":{"structured":"independent-secret-value"}}),
    ));
    c.fail(ErrorClass::Permanent);
    assert!(matches!(
        c.store
            .resolve_failure(&c.node, &["independent-secret-value".into()]),
        Err(acpflow::Error::Code(acpflow::code::CodeError::SecretOutput))
    ));
    assert!(c.store.failure_resolution(&c.node).unwrap().is_none());
    assert_eq!(c.store.flow("flow").unwrap().status, FlowStatus::Running);
    assert_eq!(
        c.store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "NodeFailureDefaulted")
            .count(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_real_code_seal_is_preserved_and_default_drives_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut d = doc(fallback());
    d["nodes"][0] = code("a", "throw new Error('independent controlled exception');");
    d["nodes"][0]["on_failure"] = fallback();
    d["flow"]["outputs"] = json!([{"name":"data","from":"nodes.a.output.structured"}]);
    let definition = load(dir.path(), &d).unwrap();
    let failed = Arc::new(AtomicUsize::new(0));
    let capture = failed.clone();
    let engine = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |e| {
            if e.kind == "NodeFailed" {
                capture.fetch_add(1, Ordering::SeqCst);
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("flow", &definition, &json!({}), dir.path())
        .unwrap();
    let _confirmation = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(failed.load(Ordering::SeqCst), 1);
    let mut store = Store::open(&db).unwrap();
    let node = store.nodes("flow").unwrap().remove(0);
    assert_eq!(node.status, NodeStatus::Failed);
    assert!(
        store.failure_resolution(&node.id).unwrap().is_none(),
        "observer must stop before handler"
    );
    let raw = node.raw_output_envelope().unwrap().to_owned();
    let connection = rusqlite::Connection::open(&db).unwrap();
    let ledger: String = connection
        .query_row(
            "SELECT ledger_json FROM code_runs WHERE node_instance_id=?1",
            [&node.id],
            |r| r.get(0),
        )
        .unwrap();
    let journal: Value = serde_json::from_str(&ledger).unwrap();
    assert!(journal["episode_count"].as_u64().unwrap() > 0);
    assert!(store.resolve_failure(&node.id, &[]).unwrap());
    let after: String = connection
        .query_row(
            "SELECT ledger_json FROM code_runs WHERE node_instance_id=?1",
            [&node.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ledger, after);
    assert_eq!(
        store.node(&node.id).unwrap().raw_output_envelope(),
        Some(raw.as_str())
    );
    let r = store.failure_resolution(&node.id).unwrap().unwrap();
    let effective: Value = serde_json::from_str(r.effective_envelope.as_deref().unwrap()).unwrap();
    assert_eq!(effective["stop_reason"], "code_error");
    assert_eq!(effective["error_class"], "permanent");
    assert_eq!(effective["structured_provenance"], "degraded");
    assert_eq!(store.flow("flow").unwrap().status, FlowStatus::Succeeded);
    assert!(recovery::scan(&store).is_ok());
}

struct Peer {
    reader: std::io::BufReader<std::net::TcpStream>,
    writer: std::net::TcpStream,
    hello: Value,
}
impl Peer {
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
                reader,
                writer,
                hello: serde_json::from_str(&line).unwrap(),
            }
        });
        match tokio::time::timeout(std::time::Duration::from_secs(20), pending).await {
            Ok(r) => r.unwrap(),
            Err(_) => {
                let _ = std::net::TcpStream::connect(address);
                panic!("independent handler peer accept watchdog")
            }
        }
    }
    fn command(&mut self, value: Value) {
        use std::io::Write;
        writeln!(self.writer, "{value}").unwrap();
        self.writer.flush().unwrap();
    }
    async fn event(mut self) -> (Self, Value) {
        tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let mut line = String::new();
            self.reader.read_line(&mut line).unwrap();
            let value = serde_json::from_str(&line).unwrap();
            (self, value)
        })
        .await
        .unwrap()
    }
}
fn peer_runtime(d: &mut Value, port: u16) {
    d["runtimes"]["unused"] = json!({"command":if cfg!(windows) { "python" } else { "python3" },"args":[Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/verify_m2_fan_out_peer.py"),port.to_string()]});
}
async fn outcome(
    task: tokio::task::JoinHandle<acpflow::Result<acpflow::engine::Outcome>>,
) -> FlowStatus {
    tokio::time::timeout(std::time::Duration::from_secs(25), task)
        .await
        .expect("handler driver watchdog")
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_engine_retries_real_agent_before_final_handler() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = doc(fallback());
    peer_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0]["limits"]["retry"] = json!({"max_attempts":2,"backoff":"exponential"});
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({}), dir.path())
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    let mut first = Peer::accept(&listener).await;
    first.command(json!({"op":"fail"}));
    let mut second = Peer::accept(&listener).await;
    let s = Store::open_read_only(&db).unwrap();
    let node = s.nodes("flow").unwrap().remove(0);
    assert_eq!(node.attempt, 2);
    assert!(s.failure_resolution(&node.id).unwrap().is_none());
    drop(s);
    second.command(json!({"op":"fail"}));
    assert_eq!(outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let events = s.events(Some("flow")).unwrap();
    assert_eq!(
        events.iter().filter(|e| e.kind == "RetryScheduled").count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "NodeFailureDefaulted")
            .count(),
        1
    );
    assert_eq!(s.flow_metering("flow").unwrap().turns, 2);
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_fanout_collect_children_do_not_inherit_parent_handler() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = doc(fallback());
    peer_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0]["fan_out"] = json!({"items":"flow.input.items","max_items":3,"concurrency":1,"failure_policy":"collect"});
    d["nodes"][0]["input"]["template"] = json!("{{index}}");
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({"items":[7,8,9]}), dir.path())
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    for expected in 0..3 {
        let mut peer = Peer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected.to_string());
        peer.command(json!({"op":"fail"}));
    }
    assert_eq!(outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("flow").unwrap().remove(0);
    assert_eq!(parent.status, NodeStatus::Succeeded);
    assert!(s.failure_resolution(&parent.id).unwrap().is_none());
    let children = s.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(children.len(), 3);
    for child in children {
        let f = s.flow(&child).unwrap();
        assert!(f.definition.definition.nodes[0].failure_policy().is_none());
        assert_eq!(f.status, FlowStatus::Failed);
    }
    assert_eq!(
        s.flow_output("flow")
            .unwrap()
            .unwrap()
            .structured
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(s.flow_metering("flow").unwrap().turns, 3);
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_fanout_handler_waits_for_cancel_ack_and_actual_reaping() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = doc(fallback());
    peer_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0]["fan_out"] = json!({"items":"flow.input.items","max_items":3,"concurrency":2,"failure_policy":"fail_fast"});
    d["nodes"][0]["input"]["template"] = json!("{{index}}");
    let definition = load(dir.path(), &d).unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = observed.clone();
    let engine = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |e| {
            capture.lock().unwrap().push(e.clone());
            Ok(())
        }),
    );
    engine
        .create("flow", &definition, &json!({"items":[7,8,9]}), dir.path())
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    let mut a = Peer::accept(&listener).await;
    let mut b = Peer::accept(&listener).await;
    if a.hello["prompt"] == "1" {
        std::mem::swap(&mut a, &mut b);
    }
    a.command(json!({"op":"fail"}));
    let (mut b, event) = b.event().await;
    assert_eq!(event["kind"], "cancel_seen");
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("flow").unwrap().remove(0);
    let children = s.fan_out_children(&parent.id, 1).unwrap();
    assert_eq!(children.len(), 2);
    assert!(s.failure_resolution(&parent.id).unwrap().is_none());
    assert!(!task.is_finished());
    drop(s);
    b.command(json!({"op":"cancel_ack"}));
    assert_eq!(outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(s.node(&parent.id).unwrap().status, NodeStatus::Failed);
    let r = s.failure_resolution(&parent.id).unwrap().unwrap();
    {
        let events = observed.lock().unwrap();
        let resolution = events
            .iter()
            .position(|e| e.event_id == r.event_id)
            .unwrap();
        for child in &children {
            assert!(
                events[..resolution]
                    .iter()
                    .any(|e| e.kind == "process_exit" && &e.flow_instance_id == child),
                "child not reaped before parent handler"
            );
        }
    }
    assert_eq!(s.flow_metering("flow").unwrap().turns, 2);
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

fn single_role_loop(policy: Option<Value>, max: u32) -> Value {
    let mut a = agent("a");
    a["input"]["template"] = json!("n={{flow.input.structured.n}}");
    if let Some(p) = policy {
        a["on_failure"] = p;
    }
    json!({"acpflow_version":"1","flow":{"id":"loop-handler","contract_version":"1"},"runtimes":{"unused":{"command":"independent-not-started"}},"nodes":[a],"edges":[{"id":"begin","from":"start","to":"a"},{"id":"done","from":"a","to":"end"},{"id":"exhausted","from":"a","to":"end"}],"loop_region":{"id":"repeat","max_iterations":max,"body":["nodes.a"],"exit_gate":"nodes.a.output.text == \"n=2\"","on_exhausted":"exhausted"}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_loop_ready_before_failure_fence_rebuilds_earlier_success_owner() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = single_role_loop(Some(json!({"default_output":{"structured":{"n":2}}})), 3);
    peer_runtime(&mut d, listener.local_addr().unwrap().port());
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create(
            "flow",
            &definition,
            &json!({"structured":{"n":0}}),
            dir.path(),
        )
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    let mut first = Peer::accept(&listener).await;
    assert_eq!(first.hello["prompt"], "n=0");
    let old_session = first.hello["session"].clone();
    first.command(json!({"op":"success"}));
    // Round 2 lacks structured.n in the previous agent envelope and must fail
    // preparation before SessionReady. Its default restores n for round 3.
    let mut third = Peer::accept(&listener).await;
    assert_eq!(third.hello["prompt"], "n=2");
    assert_ne!(third.hello["session"], old_session);
    let s = Store::open_read_only(&db).unwrap();
    let nodes = s.nodes("flow").unwrap();
    let second = nodes.iter().find(|n| n.iteration == Some(2)).unwrap();
    assert_eq!(second.status, NodeStatus::Failed);
    assert!(second.resume_token.is_none());
    assert!(s.failure_resolution(&second.id).unwrap().is_some());
    let first_node = nodes.iter().find(|n| n.iteration == Some(1)).unwrap();
    let old_hint = first_node.resume_token.clone();
    let first_id = first_node.id.clone();
    assert!(old_hint.is_some());
    drop(s);
    third.command(json!({"op":"success"}));
    assert_eq!(outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let events = s.events(Some("flow")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "LoopSessionRebuilt")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "LoopSessionTransfer")
            .count(),
        0
    );
    assert_eq!(s.node(&first_id).unwrap().resume_token, old_hint);
    let connection = rusqlite::Connection::open(&db).unwrap();
    let (fences, consumed): (i64, i64) = connection
        .query_row(
            "SELECT COUNT(*),COUNT(consumed_event_id) FROM loop_role_reset_fences",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((fences, consumed), (1, 1));
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_unhandled_loop_preparation_failure_is_not_exhaustion() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let d = single_role_loop(None, 1);
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({}), dir.path())
        .unwrap();
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Failed
    );
    let s = Store::open_read_only(&db).unwrap();
    let events = s.events(Some("flow")).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "NodeStart" && e.payload["preparation_failed"] == true)
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "LoopRoundClosed" || e.kind == "prompt_dispatch")
            .count(),
        0
    );
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[test]
fn independent_large_degraded_loop_input_fails_without_consuming_exhausted_edge() {
    let mut d = single_role_loop(
        Some(json!({"default_output":{"structured":"x".repeat(1048570)}})),
        2,
    );
    d["loop_region"]["exit_gate"] = json!("false == true");
    let mut c = Case::new(d);
    c.fail(ErrorClass::Permanent);
    assert!(c.store.resolve_failure(&c.node, &[]).unwrap());
    assert_eq!(c.store.flow("flow").unwrap().status, FlowStatus::Failed);
    let events = c.store.events(Some("flow")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "LoopRoundClosed" || e.kind == "LoopNextIteration")
            .count(),
        0
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == "FlowFailed" && e.payload["reason"] == "loop_input_limit")
    );
    assert!(recovery::scan(&c.store).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_parent_whole_batch_retry_finishes_before_one_parent_handler() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = doc(fallback());
    peer_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0]["fan_out"] = json!({"items":"flow.input.items","max_items":3,"concurrency":2,"failure_policy":"fail_fast"});
    d["nodes"][0]["input"]["template"] = json!("{{index}}");
    d["nodes"][0]["limits"]["retry"] = json!({"max_attempts":2,"backoff":"exponential"});
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({"items":[7,8,9]}), dir.path())
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    let mut old_children = Vec::new();
    for attempt in 1..=2 {
        let mut a = Peer::accept(&listener).await;
        let mut b = Peer::accept(&listener).await;
        if a.hello["prompt"] == "1" {
            std::mem::swap(&mut a, &mut b);
        }
        a.command(json!({"op":"fail"}));
        let (mut b, notice) = b.event().await;
        assert_eq!(notice["kind"], "cancel_seen");
        let s = Store::open_read_only(&db).unwrap();
        let parent = s.nodes("flow").unwrap().remove(0);
        assert_eq!(parent.attempt, attempt);
        assert!(s.failure_resolution(&parent.id).unwrap().is_none());
        let children = s.fan_out_children(&parent.id, attempt).unwrap();
        assert_eq!(children.len(), 2);
        assert!(children.iter().all(|id| !old_children.contains(id)));
        old_children.extend(children);
        drop(s);
        b.command(json!({"op":"cancel_ack"}));
    }
    assert_eq!(outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let parent = s.nodes("flow").unwrap().remove(0);
    assert_eq!(parent.attempt, 2);
    let events = s.events(Some("flow")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "NodeFailureDefaulted")
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter(|e| e.kind == "RetryScheduled").count(),
        1
    );
    assert_eq!(s.flow_metering("flow").unwrap().turns, 4);
    for id in old_children {
        assert!(matches!(
            s.flow(&id).unwrap().status,
            FlowStatus::Failed | FlowStatus::Cancelled
        ));
    }
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[test]
fn independent_gate_and_approval_select_their_declared_normal_edge_after_default() {
    for gate in [false, true] {
        let structured = if gate {
            json!({"edge":"no"})
        } else {
            json!({"approved":false})
        };
        let mut d = doc(json!({"default_output":{"structured":structured}}));
        let mut nodes = Vec::new();
        if gate {
            nodes.push(agent("seed"));
        }
        nodes.push(if gate{json!({"id":"a","type":"gate","input":{"source":"nodes.seed.output"},"default_edge":"no","on_failure":d["nodes"][0]["on_failure"].clone()})}else{json!({"id":"a","type":"approval","input":{"template":"constant"},"approve_edge":"yes","reject_edge":"no","on_failure":d["nodes"][0]["on_failure"].clone()})});
        d["nodes"] = json!(nodes);
        d["flow"]["outputs"] = json!([]);
        d["edges"] = json!([{"id":"begin","from":"start","to":if gate{"seed"}else{"a"}},{"id":"yes","from":"a","to":"end","when":"structured.ok == true"},{"id":"no","from":"a","to":"end"}]);
        if gate {
            d["edges"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"seed_a","from":"seed","to":"a"}));
        } else {
            d["edges"][1].as_object_mut().unwrap().remove("when");
        }
        let mut c = Case::new(d);
        if gate {
            complete(&mut c.store, &c.node, json!({"ok":true}));
            c.store.advance(&c.node, "a", json!({})).unwrap();
            c.node = c.store.flow("flow").unwrap().current_node_ids[0].clone();
        }
        c.fail(ErrorClass::Permanent);
        assert!(c.store.resolve_failure(&c.node, &[]).unwrap());
        assert_eq!(
            c.store
                .failure_resolution(&c.node)
                .unwrap()
                .unwrap()
                .edge_id
                .as_deref(),
            Some("no")
        );
        assert_eq!(c.store.node(&c.node).unwrap().status, NodeStatus::Failed);
        assert_eq!(c.store.flow("flow").unwrap().status, FlowStatus::Succeeded);
        assert!(recovery::scan(&c.store).is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_approval_rejection_is_success_not_failure_handler() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut d = doc(fallback());
    d["nodes"][0] = json!({"id":"a","type":"approval","input":{"template":"Review"},"approve_edge":"yes","reject_edge":"no","on_failure":fallback()});
    d["edges"] = json!([{"id":"begin","from":"start","to":"a"},{"id":"yes","from":"a","to":"end"},{"id":"no","from":"a","to":"end"}]);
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
    s.decide(&node.id, None, false, "").unwrap();
    drop(s);
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(s.node(&node.id).unwrap().status, NodeStatus::Succeeded);
    assert!(s.failure_resolution(&node.id).unwrap().is_none());
    assert_eq!(
        s.flow_output("flow").unwrap().unwrap().structured["approved"],
        false
    );
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[test]
fn independent_loop_failure_routes_cannot_escape_or_make_cycles() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = single_role_loop(Some(json!({"route":"failure"})), 2);
    d["nodes"].as_array_mut().unwrap().push(agent("outside"));
    d["edges"].as_array_mut().unwrap().extend([
        json!({"id":"failure","from":"a","to":"outside"}),
        json!({"id":"outside_end","from":"outside","to":"end"}),
    ]);
    assert!(load(dir.path(), &d).is_err());
    d["edges"][3]["to"] = json!("a");
    assert!(load(dir.path(), &d).is_err());
}

struct CountingVault {
    vault: acpflow::vault::Vault,
    unlocked: acpflow::vault::UnlockedVault,
    reads: Arc<AtomicUsize>,
}
impl acpflow::vault::Resolver for CountingVault {
    fn matches_database(&self, database: &Path) -> acpflow::Result<()> {
        self.vault.matches_database(database)
    }
    fn resolve(
        &self,
        reference: &acpflow::vault::SecretReference,
    ) -> acpflow::vault::VaultResult<zeroize::Zeroizing<Vec<u8>>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.unlocked.resolve(reference)
    }
}
fn handler_vault(db: &Path, root: &Path, reads: Arc<AtomicUsize>) -> (Store, Arc<CountingVault>) {
    let store = Store::open(db).unwrap();
    // Temp paths may use an 8.3 alias on Windows; the private namespace rejects
    // aliases rather than repairing them. Supply the actual canonical parent.
    let canonical = dunce::canonicalize(root).unwrap();
    let vault =
        acpflow::vault::Vault::new(db, &canonical.join("vault-private/keyring.json")).unwrap();
    let pass = b"independent-handler-vault-passphrase";
    vault.initialize(pass).unwrap();
    vault
        .register("TOKEN", "independent-provider-value", pass)
        .unwrap();
    let unlocked = vault.unlock(pass).unwrap();
    (
        store,
        Arc::new(CountingVault {
            vault,
            unlocked,
            reads,
        }),
    )
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_code_route_after_restart_does_not_resolve_old_secret_provider() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut d = doc(json!({"route":"repair"}));
    d["nodes"][0] = code("a", "throw new Error('independent controlled failure');");
    d["nodes"][0]["secrets"] = json!(["TOKEN"]);
    d["nodes"][0]["on_failure"] = json!({"route":"repair"});
    let mut repair = code("repair", "return {original:input.error_class,fixed:true};");
    repair["input"]["source"] = json!("nodes.a.output");
    d["nodes"].as_array_mut().unwrap().push(repair);
    d["edges"].as_array_mut().unwrap().extend([
        json!({"id":"repair","from":"a","to":"repair"}),
        json!({"id":"repaired","from":"repair","to":"end"}),
    ]);
    d["flow"]["outputs"] = json!([{"name":"fixed","from":"nodes.repair.output.structured.fixed"},{"name":"original","from":"nodes.repair.output.structured.original"}]);
    let definition = load(dir.path(), &d).unwrap();
    let stop = Arc::new(AtomicUsize::new(0));
    let capture = stop.clone();
    let (store, vault) = handler_vault(&db, dir.path(), Arc::new(AtomicUsize::new(0)));
    let first = Engine::new(
        store,
        Arc::new(move |e| {
            if e.kind == "NodeFailed" && capture.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_vault_resolver(vault)
    .unwrap()
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    first
        .create("flow", &definition, &json!({}), dir.path())
        .unwrap();
    let _confirmation = first.drive("flow").await;
    first.shutdown().await;
    assert_eq!(stop.load(Ordering::SeqCst), 1);
    let s = Store::open_read_only(&db).unwrap();
    let node = s.nodes("flow").unwrap().remove(0);
    assert_eq!(node.status, NodeStatus::Failed);
    assert!(s.failure_resolution(&node.id).unwrap().is_none());
    let original = node.raw_output_envelope().unwrap().to_owned();
    drop(s);
    drop(first);
    let restarted = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    assert_eq!(
        restarted.drive("flow").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(
        s.node(&node.id).unwrap().raw_output_envelope(),
        Some(original.as_str())
    );
    assert_eq!(
        s.flow_output("flow").unwrap().unwrap().structured,
        json!({"fixed":true,"original":"permanent"})
    );
    assert!(recovery::scan(&s).is_ok());
    restarted.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_agent_extraction_failure_keeps_success_and_normal_gate_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std::fs::write(
        dir.path().join("answer.json"),
        r#"{"type":"object","required":["ok"],"properties":{"ok":{"type":"boolean"}}}"#,
    )
    .unwrap();
    let mut d = doc(fallback());
    peer_runtime(&mut d, listener.local_addr().unwrap().port());
    d["nodes"][0]["output_contract"] =
        json!({"structured":"json_final","schema_ref":"answer.json"});
    d["nodes"].as_array_mut().unwrap().push(json!({"id":"gate","type":"gate","input":{"source":"nodes.a.output"},"default_edge":"no","fallback_edge":"no"}));
    d["edges"] = json!([{"id":"begin","from":"start","to":"a"},{"id":"next","from":"a","to":"gate"},{"id":"yes","from":"gate","to":"end","when":"structured.ok == true"},{"id":"no","from":"gate","to":"end"}]);
    let definition = load(dir.path(), &d).unwrap();
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({}), dir.path())
        .unwrap();
    let running = engine.clone();
    let task = tokio::spawn(async move { running.drive("flow").await });
    let mut peer = Peer::accept(&listener).await;
    assert!(peer.hello["prompt"].as_str().unwrap().contains("constant"));
    peer.command(json!({"op":"success"}));
    assert_eq!(outcome(task).await, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let node = s
        .nodes("flow")
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "a")
        .unwrap();
    assert_eq!(node.status, NodeStatus::Succeeded);
    assert!(node.output_envelope.as_ref().unwrap().structured.is_null());
    assert!(node.output_envelope.as_ref().unwrap().error_class.is_none());
    assert!(s.failure_resolution(&node.id).unwrap().is_none());
    assert!(
        s.events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "EdgeSelected"
                && e.payload["decision"]["edge"] == "no"
                && e.payload["decision"]["fallback"] == true)
    );
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_engine_resolved_secret_rejects_fallback_before_terminal_output() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut d = doc(fallback());
    d["nodes"][0] = code("a", "throw new Error('independent guard failure');");
    d["nodes"][0]["secrets"] = json!(["TOKEN"]);
    d["nodes"][0]["on_failure"] =
        json!({"default_output":{"structured":"independent-provider-value"}});
    let definition = load(dir.path(), &d).unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let (store, vault) = handler_vault(&db, dir.path(), reads.clone());
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault_resolver(vault)
        .unwrap()
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("flow", &definition, &json!({}), dir.path())
        .unwrap();
    assert_eq!(
        engine.drive("flow").await.unwrap().status,
        FlowStatus::Failed
    );
    assert!(
        reads.load(Ordering::SeqCst) > 0,
        "provider resolution premise not reached"
    );
    let s = Store::open_read_only(&db).unwrap();
    let node = s.nodes("flow").unwrap().remove(0);
    assert_eq!(node.status, NodeStatus::Failed);
    let events = s.events(Some("flow")).unwrap();
    assert!(
        events.iter().any(|e| e.kind == "CodeEpisodeClosed"),
        "actual code failure episode was not sealed"
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == "FlowFailed" && e.payload["reason"] == "failure_output_rejected"),
        "runtime handler guard not reached"
    );
    assert!(s.failure_resolution(&node.id).unwrap().is_none());
    assert!(s.flow_output_raw("flow").unwrap().is_none());
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "NodeFailureDefaulted" || e.kind == "FlowOutputsEvaluated")
            .count(),
        0
    );
    assert!(recovery::scan(&s).is_ok());
    engine.shutdown().await;
}
