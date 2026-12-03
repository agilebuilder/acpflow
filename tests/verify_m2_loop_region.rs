//! Loop contract acceptance originally authored independently.
//! SQLite snapshot preparation is amended by the implementation author; the
//! original corruption mutations and rejection oracles require independent revalidation.
use acpflow::{definition::LoadedDefinition, engine::Engine, state::FlowStatus, store::Store};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc};
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
fn step(id: &str, source: &str, body: &str) -> Value {
    json!({"id":id,"type":"code","input":{"source":source},"code":body,"limits":{"timeout_ms":3000}})
}
fn code_loop(max: u32, exit: &str) -> Value {
    json!({"acpflow_version":"1","flow":{"id":"independent-loop","contract_version":"1"},"runtimes":{},
        "nodes":[step("step","flow.input","return { n: (input.structured ? input.structured.n : input.n) + 1 };")],
        "edges":[{"id":"begin","from":"start","to":"step"},{"id":"normal","from":"step","to":"end"},{"id":"spent","from":"step","to":"end"}],
        "loop_region":{"id":"repeat","max_iterations":max,"exit_gate":exit,"body":["nodes.step"],"on_exhausted":"spent"}})
}
fn load(dir: &Path, doc: &Value) -> acpflow::Result<LoadedDefinition> {
    let p = dir.join("independent-loop.yaml");
    fs::write(&p, serde_yaml::to_string(doc).unwrap()).unwrap();
    LoadedDefinition::load(&p)
}
fn engine(db: &Path) -> Engine {
    Engine::new(Store::open(db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
#[test]
fn independent_loop_rejects_malformed_boundaries_and_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let valid = code_loop(3, "nodes.step.output.structured.n >= 2");
    assert!(load(dir.path(), &valid).is_ok());
    for (field, value) in [
        ("max_iterations", json!(0)),
        ("max_iterations", json!(-1)),
        ("max_iterations", json!(1.5)),
        ("max_iterations", json!(4294967296u64)),
        ("body", json!([])),
        ("body", json!(["nodes.step", "nodes.step"])),
        ("body", json!(["nodes.missing"])),
        ("body", json!(["step"])),
        ("on_exhausted", json!("missing")),
        (
            "exit_gate",
            json!("nodes.missing.output.structured.pass == true"),
        ),
        ("unknown", json!(true)),
    ] {
        let mut doc = valid.clone();
        doc["loop_region"][field] = value.clone();
        assert!(load(dir.path(), &doc).is_err(), "accepted {field}={value}");
    }
    for field in ["max_iterations", "body", "exit_gate", "on_exhausted"] {
        let mut doc = valid.clone();
        doc["loop_region"].as_object_mut().unwrap().remove(field);
        assert!(load(dir.path(), &doc).is_err(), "accepted missing {field}");
    }
    let mut doc = valid.clone();
    doc["nodes"][0]["id"] = json!("@loop/repeat/1/step");
    assert!(load(dir.path(), &doc).is_err());
    let mut doc = valid;
    doc["edges"][1]["to"] = json!("step");
    assert!(
        load(dir.path(), &doc).is_err(),
        "implicit feedback accepted"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_code_rounds_exit_at_first_middle_last_or_exhaust_without_extra_round() {
    for (max, threshold, expected, status, edge) in [
        (3, 1, 1, "exited", "normal"),
        (3, 2, 2, "exited", "normal"),
        (3, 3, 3, "exited", "normal"),
        (3, 9, 3, "exhausted", "spent"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let doc = code_loop(
            max,
            &format!("nodes.step.output.structured.n >= {threshold}"),
        );
        let definition = load(dir.path(), &doc).unwrap();
        let e = engine(&db);
        let original = json!({"n":0,"original":"frozen"});
        e.create(
            "loop",
            &definition,
            &original,
            &dir.path().join("workspace"),
        )
        .unwrap();
        let result = e.drive("loop").await.unwrap();
        assert_eq!(result.status, FlowStatus::Succeeded);
        assert_eq!(result.output.unwrap().structured, json!({"n":expected}));
        let s = Store::open_read_only(&db).unwrap();
        assert_eq!(s.flow("loop").unwrap().input, original);
        let mut nodes = s.nodes("loop").unwrap();
        nodes.sort_by_key(|n| n.iteration);
        assert_eq!(nodes.len(), expected as usize);
        for (offset, node) in nodes.iter().enumerate() {
            assert_eq!(node.node_id, "step");
            assert_eq!(node.region_id.as_deref(), Some("repeat"));
            assert_eq!(node.iteration, Some(offset as u32 + 1));
            assert_eq!(node.attempt, 1);
            let round = s.loop_round(node).unwrap().unwrap();
            assert_eq!(round.iteration, offset as u32 + 1);
            if offset == 0 {
                assert_eq!(round.input, original);
            } else {
                assert_eq!(
                    round.input,
                    nodes[offset - 1]
                        .output_envelope
                        .as_ref()
                        .unwrap()
                        .as_value()
                        .unwrap()
                );
            }
            let frozen: Value =
                serde_json::from_str(node.input_snapshot.as_ref().unwrap()).unwrap();
            assert_eq!(frozen["input"], round.input);
            assert_eq!(
                round.status,
                if offset + 1 == nodes.len() {
                    status
                } else {
                    "continued"
                }
            );
            assert_eq!(round.plan["step"].state, "selected");
        }
        let last = s.loop_round(nodes.last().unwrap()).unwrap().unwrap();
        assert_eq!(last.edge_id.as_deref(), Some(edge));
        assert_eq!(last.exit_gate_result, Some(status == "exited"));
        let events = s.events(Some("loop")).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "LoopNextIteration")
                .count(),
            expected as usize - 1
        );
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "LoopRoundClosed")
                .count(),
            1
        );
        assert!(events.iter().all(|x| !matches!(
            x.kind.as_str(),
            "prompt_dispatch" | "SessionReady" | "LoopSessionTransfer"
        )));
        assert_eq!(s.flow_metering("loop").unwrap().turns, 0);
        let count = events.len();
        drop(s);
        assert_eq!(e.drive("loop").await.unwrap().status, FlowStatus::Succeeded);
        assert_eq!(
            Store::open_read_only(&db)
                .unwrap()
                .events(Some("loop"))
                .unwrap()
                .len(),
            count
        );
        e.shutdown().await;
    }
}
fn diamond() -> Value {
    json!({"acpflow_version":"1","flow":{"id":"independent-diamond","contract_version":"1"},"runtimes":{},
        "nodes":[step("head","flow.input","return { n: input.structured ? input.structured.n + 1 : input.n + 1 };"),
          {"id":"choose","type":"gate","input":{"source":"nodes.head.output"},"default_edge":"to_right"},
          step("left","nodes.head.output","return {n:input.structured.n,branch:'left'};"),step("right","nodes.head.output","return {n:input.structured.n,branch:'right'};"),
          step("tail","nodes.head.output","return {n:input.structured.n};")],
        "edges":[{"id":"begin","from":"start","to":"head"},{"id":"check","from":"head","to":"choose"},
          {"id":"to_left","from":"choose","to":"left","when":"structured.n == 1"},{"id":"to_right","from":"choose","to":"right"},
          {"id":"left_join","from":"left","to":"tail"},{"id":"right_join","from":"right","to":"tail"},
          {"id":"normal","from":"tail","to":"end"},{"id":"spent","from":"tail","to":"end"}],
        "loop_region":{"id":"repeat","max_iterations":2,"exit_gate":"nodes.tail.output.structured.n == 2","body":["nodes.head","nodes.choose","nodes.left","nodes.right","nodes.tail"],"on_exhausted":"spent"}})
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_diamond_records_not_selected_without_creating_skipped_occurrences() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let definition = load(dir.path(), &diamond()).unwrap();
    let e = engine(&db);
    e.create(
        "diamond",
        &definition,
        &json!({"n":0}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("diamond").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    let nodes = s.nodes("diamond").unwrap();
    assert_eq!(nodes.len(), 8);
    for (iteration, selected, skipped) in [(1, "left", "right"), (2, "right", "left")] {
        let first = nodes
            .iter()
            .find(|n| n.iteration == Some(iteration) && n.node_id == "head")
            .unwrap();
        let round = s.loop_round(first).unwrap().unwrap();
        assert_eq!(round.plan[selected].state, "selected");
        assert_eq!(round.plan[skipped].state, "not_selected");
        assert!(round.plan[skipped].instance_id.is_none());
        assert!(
            !nodes
                .iter()
                .any(|n| n.iteration == Some(iteration) && n.node_id == skipped)
        );
    }
    assert_eq!(s.flow("diamond").unwrap().input, json!({"n":0}));
    drop(s);
    e.shutdown().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_skipped_current_branch_never_reads_previous_round_success() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut doc = diamond();
    doc["nodes"][4]["input"]["source"] = json!("nodes.left.output");
    let definition = load(dir.path(), &doc).unwrap();
    let e = engine(&db);
    e.create(
        "scope",
        &definition,
        &json!({"n":0}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(e.drive("scope").await.unwrap().status, FlowStatus::Failed);
    let s = Store::open_read_only(&db).unwrap();
    assert!(
        !s.nodes("scope")
            .unwrap()
            .iter()
            .any(|n| n.iteration == Some(2) && n.node_id == "left")
    );
    assert!(
        s.events(Some("scope"))
            .unwrap()
            .iter()
            .all(|x| x.kind != "LoopRoundClosed")
    );
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_loop_approval_last_node_waits_per_occurrence_and_rebinds_next_input() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let doc = json!({"acpflow_version":"1","flow":{"id":"approval-loop","contract_version":"1"},"runtimes":{},
        "nodes":[{"id":"review","type":"approval","input":{"template":"Review this round"},"approve_edge":"yes","reject_edge":"no"}],
        "edges":[{"id":"begin","from":"start","to":"review"},{"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}],
        "loop_region":{"id":"repeat","max_iterations":2,"exit_gate":"nodes.review.output.structured.approved == true","body":["nodes.review"],"on_exhausted":"no"}});
    let definition = load(dir.path(), &doc).unwrap();
    let e = engine(&db);
    e.create(
        "approval-loop",
        &definition,
        &json!({"n":0}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    for approved in [false, true] {
        assert_eq!(
            e.drive("approval-loop").await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let mut s = Store::open(&db).unwrap();
        let requests = s.pending_approvals(Some("approval-loop")).unwrap();
        assert_eq!(requests.len(), 1);
        s.decide(
            &requests[0].node_instance_id,
            Some(&requests[0].request_id),
            approved,
            "independent decision",
        )
        .unwrap();
    }
    assert_eq!(
        e.drive("approval-loop").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    let mut nodes = s.nodes("approval-loop").unwrap();
    nodes.sort_by_key(|n| n.iteration);
    assert_eq!(nodes.len(), 2);
    assert_ne!(nodes[0].id, nodes[1].id);
    for node in &nodes {
        assert_eq!(node.node_id, "review");
        assert!(node.resume_token.is_none());
        assert_eq!(node.attempt, 1);
    }
    assert_eq!(
        s.loop_round(&nodes[1]).unwrap().unwrap().input,
        nodes[0]
            .output_envelope
            .as_ref()
            .unwrap()
            .as_value()
            .unwrap()
    );
    assert_eq!(
        s.loop_round(&nodes[1]).unwrap().unwrap().edge_id.as_deref(),
        Some("yes")
    );
    assert_eq!(s.flow_metering("approval-loop").unwrap().turns, 0);
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_gate_flow_input_uses_original_then_previous_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut doc = diamond();
    doc["nodes"][1]["input"]["source"] = json!("flow.input");
    doc["edges"][2]["when"] = json!("n == 0");
    let definition = load(dir.path(), &doc).unwrap();
    let e = engine(&db);
    e.create(
        "gate-scope",
        &definition,
        &json!({"n":0}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("gate-scope").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let s = Store::open_read_only(&db).unwrap();
    let nodes = s.nodes("gate-scope").unwrap();
    for (iteration, branch) in [(1, "left"), (2, "right")] {
        assert!(
            nodes
                .iter()
                .any(|n| n.iteration == Some(iteration) && n.node_id == branch)
        );
    }
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_loop_control_commit_recovery_does_not_repeat_closed_round_or_exit() {
    use std::sync::atomic::{AtomicBool, Ordering};
    for boundary in ["NodeComplete", "LoopNextIteration", "LoopRoundClosed"] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let definition = load(
            dir.path(),
            &code_loop(2, "nodes.step.output.structured.n == 2"),
        )
        .unwrap();
        let fired = Arc::new(AtomicBool::new(false));
        let flag = fired.clone();
        let e = Engine::new(
            Store::open(&db).unwrap(),
            Arc::new(move |event| {
                if event.kind == boundary && !flag.swap(true, Ordering::SeqCst) {
                    return Err(acpflow::Error::Storage);
                }
                Ok(())
            }),
        )
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
        e.create(
            "checkpoint",
            &definition,
            &json!({"n":0}),
            &dir.path().join("workspace"),
        )
        .unwrap();
        let first_result = e.drive("checkpoint").await;
        let classification = match &first_result {
            Ok(value) => format!("Ok {:?}", value.status),
            Err(error) => format!("Err {error}"),
        };
        if boundary == "NodeComplete" {
            assert!(
                matches!(first_result,Ok(ref result) if result.status==FlowStatus::Succeeded),
                "code commit confirmation: {classification}"
            );
        } else {
            assert!(
                matches!(first_result, Err(acpflow::Error::Storage)),
                "{boundary}: {classification}"
            );
        }
        assert!(fired.load(Ordering::SeqCst));
        e.shutdown().await;
        drop(e);
        let e = engine(&db);
        assert_eq!(
            e.drive("checkpoint").await.unwrap().status,
            FlowStatus::Succeeded
        );
        let s = Store::open_read_only(&db).unwrap();
        let events = s.events(Some("checkpoint")).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "LoopNextIteration")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "LoopRoundClosed")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|x| x.kind == "CodeEpisodeStarted")
                .count(),
            2
        );
        assert_eq!(s.nodes("checkpoint").unwrap().len(), 2);
        drop(s);
        e.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_round_plan_or_input_tampering_is_corrupt_without_repair() {
    for alteration in [
        "DELETE FROM loop_rounds",
        "UPDATE loop_rounds SET snapshot=json_set(snapshot,'$.input.n',999) WHERE iteration=1",
        "UPDATE loop_rounds SET snapshot=json_set(snapshot,'$.exit_gate_result',0) WHERE iteration=2",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let definition = load(
            dir.path(),
            &code_loop(2, "nodes.step.output.structured.n == 2"),
        )
        .unwrap();
        let e = engine(&db);
        e.create(
            "corrupt",
            &definition,
            &json!({"n":0}),
            &dir.path().join("workspace"),
        )
        .unwrap();
        assert_eq!(
            e.drive("corrupt").await.unwrap().status,
            FlowStatus::Succeeded
        );
        e.shutdown().await;
        drop(e);
        let c = rusqlite::Connection::open(&db).unwrap();
        let count: i64 = c
            .query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0))
            .unwrap();
        c.execute_batch(alteration).unwrap();
        drop(c);
        let s = Store::open(&db).unwrap();
        assert!(matches!(
            acpflow::recovery::scan(&s),
            Err(acpflow::Error::Corrupt)
        ));
        drop(s);
        let c = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            count
        );
    }
}

#[test]
fn independent_loop_rejects_middle_entries_escapes_gate_tail_and_foreign_sources() {
    let dir = tempfile::tempdir().unwrap();
    let mut doc = diamond();
    doc["edges"][0]["to"] = json!("choose");
    assert!(load(dir.path(), &doc).is_err());
    let mut doc = diamond();
    doc["edges"][2]["to"] = json!("end");
    assert!(load(dir.path(), &doc).is_err());
    let mut doc = diamond();
    doc["loop_region"]["body"] = json!([
        "nodes.head",
        "nodes.left",
        "nodes.right",
        "nodes.tail",
        "nodes.choose"
    ]);
    assert!(load(dir.path(), &doc).is_err());
    let mut doc = diamond();
    doc["nodes"]
        .as_array_mut()
        .unwrap()
        .insert(0, step("outside", "flow.input", "return input;"));
    doc["edges"][0]["to"] = json!("outside");
    doc["edges"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"enter","from":"outside","to":"head"}));
    doc["nodes"][1]["input"]["source"] = json!("nodes.outside.output");
    assert!(
        load(dir.path(), &doc).is_err(),
        "body read foreign-region ancestor"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    any(target_os = "linux", windows),
    ignore = "CI-Q-LOOP-01: strict 3s native Code-producer qualification; journal input bounds have deterministic coverage"
)]
async fn independent_loop_rejects_over_one_mib_previous_envelope_before_next_round() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut doc = code_loop(2, "false == true");
    doc["nodes"][0]["code"] = json!("return 'x'.repeat(1048570);");
    let definition = load(dir.path(), &doc).unwrap();
    let e = engine(&db);
    e.create(
        "too-large",
        &definition,
        &json!({"n":0}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    assert_eq!(
        e.drive("too-large").await.unwrap().status,
        FlowStatus::Failed
    );
    let s = Store::open_read_only(&db).unwrap();
    let nodes = s.nodes("too-large").unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0]
            .output_envelope
            .as_ref()
            .unwrap()
            .structured
            .as_str()
            .unwrap()
            .len(),
        1048570
    );
    assert_eq!(
        s.events(Some("too-large"))
            .unwrap()
            .iter()
            .filter(|x| x.kind == "LoopNextIteration")
            .count(),
        0
    );
    drop(s);
    e.shutdown().await;
}

struct LoopPeer {
    _reader: std::io::BufReader<std::net::TcpStream>,
    writer: std::net::TcpStream,
    hello: Value,
}
impl LoopPeer {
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
            LoopPeer {
                _reader: reader,
                writer,
                hello: serde_json::from_str(&line).unwrap(),
            }
        });
        match tokio::time::timeout(std::time::Duration::from_secs(20), task).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                let _ = std::net::TcpStream::connect(address);
                panic!("loop peer accept watchdog");
            }
        }
    }
    fn command(&mut self, value: Value) {
        use std::io::Write;
        writeln!(self.writer, "{value}").unwrap();
        self.writer.flush().unwrap();
    }
}
fn roles_loop(dir: &Path, port: u16, reject_load: bool) -> LoadedDefinition {
    let peer =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/verify_m2_loop_region_peer.py");
    let mut args = vec![peer.to_string_lossy().into_owned(), port.to_string()];
    if reject_load {
        args.push("reject-load".into());
    }
    let agent = |id: &str| json!({"id":id,"type":"agent","runtime":"r","input":{"template":format!("{id}:{{{{flow.input.structured.n}}}}")},"output_contract":{"structured":"none"},"limits":{"timeout":"30s"}});
    let doc = json!({"acpflow_version":"1","flow":{"id":"roles","contract_version":"1"},"runtimes":{"r":{"command":if cfg!(windows) { "python" } else { "python3" },"args":args}},
  "nodes":[agent("a"),agent("b"),step("review","nodes.b.output","return {n:Number(input.text.split(':')[1])+1};")],
  "edges":[{"id":"begin","from":"start","to":"a"},{"id":"a_b","from":"a","to":"b"},{"id":"b_review","from":"b","to":"review"},{"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}],
  "loop_region":{"id":"repeat","max_iterations":2,"exit_gate":"nodes.review.output.structured.n == 2","body":["nodes.a","nodes.b","nodes.review"],"on_exhausted":"no"}});
    load(dir, &doc).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_roles_reuse_separate_sessions_and_transfer_without_mutating_old_hints() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let e = engine(&db);
    e.create(
        "roles",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("roles").await });
    let mut sessions = std::collections::BTreeMap::new();
    let mut old_hints = std::collections::BTreeMap::new();
    for expected in ["a:0", "b:0", "a:1", "b:1"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        let role = &expected[..1];
        if expected.ends_with('0') {
            sessions.insert(role.to_owned(), peer.hello["session"].clone());
            let s = Store::open_read_only(&db).unwrap();
            let node = s
                .nodes("roles")
                .unwrap()
                .into_iter()
                .find(|n| n.node_id == role && n.iteration == Some(1))
                .unwrap();
            old_hints.insert(node.id, node.resume_token);
        } else {
            assert_eq!(peer.hello["session"], sessions[role]);
        }
        peer.command(json!({"op":"success","input":11,"output":7}));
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
    assert_ne!(sessions["a"], sessions["b"]);
    let s = Store::open_read_only(&db).unwrap();
    for (id, hint) in old_hints {
        assert_eq!(s.node(&id).unwrap().resume_token, hint);
    }
    let events = s.events(Some("roles")).unwrap();
    let transfers: Vec<_> = events
        .iter()
        .filter(|x| x.kind == "LoopSessionTransfer")
        .collect();
    assert_eq!(transfers.len(), 2);
    for transfer in transfers {
        let next = events.iter().find(|x| x.seq == transfer.seq + 1).unwrap();
        assert_eq!(next.kind, "SessionReady");
        assert_eq!(next.node_instance_id, transfer.node_instance_id);
    }
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        4
    );
    let totals = s.flow_metering("roles").unwrap();
    assert_eq!(totals.turns, 4);
    assert_eq!(totals.input_tokens.known_sum, 44);
    assert!(totals.input_tokens.complete);
    drop(s);
    e.shutdown().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_owner_transfer_commit_reopens_without_second_transfer_or_extra_turn() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let fired = Arc::new(AtomicBool::new(false));
    let flag = fired.clone();
    let e = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            if event.kind == "LoopSessionTransfer" && !flag.swap(true, Ordering::SeqCst) {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    e.create(
        "transfer",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("transfer").await });
    for expected in ["a:0", "b:0"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        peer.command(json!({"op":"success"}));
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
    let e = engine(&db);
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("transfer").await });
    for expected in ["a:1", "b:1"] {
        let mut peer = LoopPeer::accept(&listener).await;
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
    assert_eq!(
        s.events(Some("transfer"))
            .unwrap()
            .iter()
            .filter(|x| x.kind == "LoopSessionTransfer")
            .count(),
        2
    );
    assert_eq!(s.flow_metering("transfer").unwrap().turns, 4);
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_resume_unavailable_rebuild_injects_current_iteration_without_rewriting_snapshot()
 {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = roles_loop(dir.path(), listener.local_addr().unwrap().port(), true);
    let flag = Arc::new(AtomicBool::new(false));
    let observed = flag.clone();
    let e = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            if event.kind == "LoopNextIteration" && !observed.swap(true, Ordering::SeqCst) {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    e.create(
        "rebuild",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("rebuild").await });
    let mut sessions = std::collections::BTreeMap::new();
    for expected in ["a:0", "b:0"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        sessions.insert(expected[..1].to_owned(), peer.hello["session"].clone());
        peer.command(json!({"op":"success"}));
    }
    assert!(matches!(task.await.unwrap(), Err(acpflow::Error::Storage)));
    e.shutdown().await;
    drop(e);
    let e = engine(&db);
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("rebuild").await });
    for expected in ["a:1", "b:1"] {
        let mut peer = LoopPeer::accept(&listener).await;
        let prompt = peer.hello["prompt"].as_str().unwrap();
        assert_eq!(prompt.lines().next().unwrap(), expected);
        assert_ne!(peer.hello["session"], sessions[&expected[..1]]);
        assert!(prompt.contains("acpflow-loop-rebuild:v1"));
        assert!(prompt.contains("\"iteration\":2"));
        let s = Store::open_read_only(&db).unwrap();
        let node = s
            .nodes("rebuild")
            .unwrap()
            .into_iter()
            .find(|n| n.node_id == expected[..1] && n.iteration == Some(2))
            .unwrap();
        assert_eq!(node.input_snapshot.as_deref(), Some(expected));
        peer.command(json!({"op":"success"}));
    }
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    assert_eq!(s.flow_metering("rebuild").unwrap().turns, 4);
    assert_eq!(
        s.events(Some("rebuild"))
            .unwrap()
            .iter()
            .filter(|x| x.kind == "recovery_summary" && x.payload["loop_iteration"] == 2)
            .count(),
        2
    );
    drop(s);
    e.shutdown().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cancel_after_committed_transfer_never_dispatches_new_owner() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let fired = Arc::new(AtomicBool::new(false));
    let flag = fired.clone();
    let e = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            if event.kind == "LoopSessionTransfer" && !flag.swap(true, Ordering::SeqCst) {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    e.create(
        "cancel-transfer",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("cancel-transfer").await });
    for expected in ["a:0", "b:0"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        peer.command(json!({"op":"success"}));
    }
    assert!(matches!(task.await.unwrap(), Err(acpflow::Error::Storage)));
    e.cancel("cancel-transfer").unwrap();
    assert_eq!(
        e.drive("cancel-transfer").await.unwrap().status,
        FlowStatus::Cancelled
    );
    let s = Store::open_read_only(&db).unwrap();
    let events = s.events(Some("cancel-transfer")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "LoopSessionTransfer")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        2
    );
    assert_eq!(s.flow_metering("cancel-transfer").unwrap().turns, 2);
    drop(s);
    e.shutdown().await;
}

fn owner_fault_database_image(
    path: &Path,
) -> std::collections::BTreeMap<String, Vec<Vec<rusqlite::types::Value>>> {
    let connection =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    connection.execute_batch("BEGIN").unwrap();
    let tables: Vec<String> = connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap()
        .query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    let mut result = std::collections::BTreeMap::new();
    for table in tables {
        let query = format!("SELECT * FROM \"{}\"", table.replace('"', "\"\""));
        let mut statement = connection.prepare(&query).unwrap();
        let columns = statement.column_count();
        let mut rows: Vec<Vec<rusqlite::types::Value>> = statement
            .query_map([], |row| {
                (0..columns)
                    .map(|index| row.get(index))
                    .collect::<rusqlite::Result<_>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        rows.sort_by_cached_key(|row| format!("{row:?}"));
        result.insert(table, rows);
    }
    connection.execute_batch("COMMIT").unwrap();
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_role_owner_foreign_identity_token_and_database_tampering_fail_closed() {
    // Keep the actual source and all mutation copies if this single controlled
    // verification fails; successful tests retain the usual tempfile cleanup.
    struct Evidence(Option<tempfile::TempDir>);
    impl Evidence {
        fn path(&self) -> &Path {
            self.0.as_ref().unwrap().path()
        }
    }
    impl Drop for Evidence {
        fn drop(&mut self) {
            if std::thread::panicking()
                && let Some(directory) = self.0.take()
            {
                eprintln!(
                    "loop owner fixture evidence retained: {}",
                    directory.keep().display()
                );
            }
        }
    }
    let dir = Evidence(Some(tempfile::tempdir().unwrap()));
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let e = engine(&db);
    e.create(
        "owner-corrupt",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("owner-corrupt").await });
    for _ in 0..4 {
        let mut peer = LoopPeer::accept(&listener).await;
        peer.command(json!({"op":"success"}));
    }
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Succeeded);
    e.shutdown().await;
    drop(e);
    let source = rusqlite::Connection::open(&db).unwrap();
    let integrity: String = source
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        integrity, "ok",
        "source database is corrupt before any fixture mutation"
    );
    let original = Store::open_read_only(&db).unwrap();
    acpflow::recovery::scan(&original).unwrap();
    drop(original);
    let source_image = owner_fault_database_image(&db);
    for (index, mutation) in [
        "DELETE FROM loop_role_owners",
        "UPDATE loop_role_owners SET owner_node_id='foreign-node'",
        "UPDATE loop_role_owners SET owner_attempt=99",
        "UPDATE loop_role_owners SET runtime_fingerprint='foreign-fingerprint'",
        "UPDATE loop_role_owners SET resume_token='foreign-token'",
        "UPDATE loop_role_owners SET flow_instance_id='foreign-flow'",
        "UPDATE engine_meta SET database_id='foreign-database'",
    ]
    .into_iter()
    .enumerate()
    {
        let copy = dir.path().join(format!("corrupt-copy-{index}.db"));
        // SQLite snapshots include committed WAL state. Each mutation gets a
        // fresh destination so no previous copy's WAL/SHM can be reused.
        source
            .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
            .unwrap();
        assert_eq!(
            owner_fault_database_image(&copy),
            source_image,
            "copy must match all original table values before mutation"
        );
        let pristine = Store::open_read_only(&copy).unwrap();
        acpflow::recovery::scan(&pristine).unwrap();
        drop(pristine);
        let c = rusqlite::Connection::open(&copy).unwrap();
        let integrity: String = c
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            integrity, "ok",
            "mutation fixture must start from a healthy snapshot"
        );
        c.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        c.execute_batch(mutation).unwrap();
        drop(c);
        match Store::open(&copy) {
            Err(acpflow::Error::Corrupt) => {}
            Ok(store) => assert!(
                matches!(
                    acpflow::recovery::scan(&store),
                    Err(acpflow::Error::Corrupt)
                ),
                "accepted {mutation}"
            ),
            Err(error) => panic!("unexpected failure for {mutation}: {error}"),
        }
        fs::remove_file(&copy).unwrap();
    }
    assert_eq!(
        owner_fault_database_image(&db),
        source_image,
        "fixture mutations must not alter the source database"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_retry_committed_before_new_ready_preserves_old_role_owner_evidence() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let path = dir.path().join("independent-loop.yaml");
    let mut doc: Value = serde_yaml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    doc["nodes"][0]["limits"]["retry"] = json!({"max_attempts":2,"backoff":"exponential"});
    let definition = load(dir.path(), &doc).unwrap();
    let fired = Arc::new(AtomicBool::new(false));
    let flag = fired.clone();
    let e = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            if event.kind == "RetryScheduled" && !flag.swap(true, Ordering::SeqCst) {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    e.create(
        "retry-role",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("retry-role").await });
    let mut peer = LoopPeer::accept(&listener).await;
    assert_eq!(peer.hello["prompt"], "a:0");
    let old_session = peer.hello["session"].clone();
    peer.command(json!({"op":"fail"}));
    assert!(matches!(task.await.unwrap(), Err(acpflow::Error::Storage)));
    assert!(fired.load(Ordering::SeqCst));
    e.shutdown().await;
    drop(e);
    let s = Store::open_read_only(&db).unwrap();
    let node = s
        .nodes("retry-role")
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "a")
        .unwrap();
    assert_eq!(node.attempt, 2);
    assert!(node.resume_token.is_none());
    assert!(acpflow::recovery::scan(&s).is_ok());
    drop(s);
    let e = engine(&db);
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("retry-role").await });
    for (index, expected) in ["a:0", "b:0", "a:1", "b:1"].iter().enumerate() {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(&peer.hello["prompt"], expected);
        if index == 0 {
            assert_ne!(peer.hello["session"], old_session);
        }
        peer.command(json!({"op":"success"}));
    }
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let totals = s.flow_metering("retry-role").unwrap();
    assert_eq!(totals.turns, 5);
    assert_eq!(totals.input_tokens.known_sum, 44);
    assert_eq!(totals.input_tokens.unknown_turns, 1);
    let nodes = s.nodes("retry-role").unwrap();
    assert_eq!(
        nodes
            .iter()
            .find(|n| n.node_id == "a" && n.iteration == Some(1))
            .unwrap()
            .attempt,
        2
    );
    assert_eq!(
        nodes
            .iter()
            .find(|n| n.node_id == "a" && n.iteration == Some(2))
            .unwrap()
            .attempt,
        1
    );
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_role_skipped_middle_round_transfers_from_previous_actual_owner() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let registry: Value = serde_yaml::from_str(
        &fs::read_to_string(dir.path().join("independent-loop.yaml")).unwrap(),
    )
    .unwrap();
    let mut doc = diamond();
    doc["runtimes"] = registry["runtimes"].clone();
    for (index, id) in [(2, "left"), (3, "right")] {
        doc["nodes"][index] = json!({"id":id,"type":"agent","runtime":"r","input":{"template":format!("{id}:{{{{flow.input.structured.n}}}}")},"output_contract":{"structured":"none"},"limits":{"timeout":"30s"}});
    }
    doc["edges"][2]["when"] = json!("structured.n == 1 or structured.n == 3");
    doc["loop_region"]["max_iterations"] = json!(3);
    doc["loop_region"]["exit_gate"] = json!("nodes.tail.output.structured.n == 3");
    let definition = load(dir.path(), &doc).unwrap();
    let e = engine(&db);
    e.create(
        "skip-role",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("skip-role").await });
    let mut first = None;
    for expected in ["left:0", "right:1", "left:2"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        if expected == "left:0" {
            first = Some(peer.hello["session"].clone());
        }
        if expected == "left:2" {
            assert_eq!(Some(peer.hello["session"].clone()), first);
        }
        peer.command(json!({"op":"success"}));
    }
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    assert!(
        !s.completed_outputs("skip-role")
            .unwrap()
            .contains_key("right")
    );
    let nodes = s.nodes("skip-role").unwrap();
    assert!(
        !nodes
            .iter()
            .any(|n| n.node_id == "left" && n.iteration == Some(2))
    );
    let transfers: Vec<_> = s
        .events(Some("skip-role"))
        .unwrap()
        .into_iter()
        .filter(|x| x.kind == "LoopSessionTransfer")
        .collect();
    assert_eq!(transfers.len(), 1);
    let previous = s
        .node(transfers[0].payload["old_node_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(previous.iteration, Some(1));
    assert_eq!(
        s.node(transfers[0].node_instance_id.as_ref().unwrap())
            .unwrap()
            .iteration,
        Some(3)
    );
    assert_eq!(s.flow_metering("skip-role").unwrap().turns, 3);
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_loop_fanout_children_have_new_sessions_each_round_and_no_role_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let registry: Value = serde_yaml::from_str(
        &fs::read_to_string(dir.path().join("independent-loop.yaml")).unwrap(),
    )
    .unwrap();
    let doc = json!({"acpflow_version":"1","flow":{"id":"loop-map","contract_version":"1"},"runtimes":registry["runtimes"],
  "nodes":[{"id":"map","type":"agent","runtime":"r","fan_out":{"items":"flow.input.structured.items","max_items":2,"concurrency":2},"input":{"template":"{{item}}:{{flow.input.structured.n}}"},"output_contract":{"structured":"none"},"limits":{"timeout":"30s"}},step("review","nodes.map.output","return {n:Number(input.structured[0].text.split(':')[1])+1,items:[1,2]};")],
  "edges":[{"id":"begin","from":"start","to":"map"},{"id":"map_review","from":"map","to":"review"},{"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}],
  "loop_region":{"id":"repeat","max_iterations":2,"exit_gate":"nodes.review.output.structured.n == 2","body":["nodes.map","nodes.review"],"on_exhausted":"no"}});
    let definition = load(dir.path(), &doc).unwrap();
    let e = engine(&db);
    e.create(
        "loop-map",
        &definition,
        &json!({"structured":{"n":0,"items":[1,2]}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("loop-map").await });
    let mut sessions = std::collections::BTreeSet::new();
    for iteration in 0..2 {
        let mut a = LoopPeer::accept(&listener).await;
        let mut b = LoopPeer::accept(&listener).await;
        let prompts = std::collections::BTreeSet::from([
            a.hello["prompt"].as_str().unwrap().to_owned(),
            b.hello["prompt"].as_str().unwrap().to_owned(),
        ]);
        assert_eq!(
            prompts,
            std::collections::BTreeSet::from([format!("1:{iteration}"), format!("2:{iteration}")])
        );
        assert!(sessions.insert(a.hello["session"].to_string()));
        assert!(sessions.insert(b.hello["session"].to_string()));
        a.command(json!({"op":"success"}));
        b.command(json!({"op":"success"}));
    }
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Succeeded);
    let s = Store::open_read_only(&db).unwrap();
    let maps: Vec<_> = s
        .nodes("loop-map")
        .unwrap()
        .into_iter()
        .filter(|n| n.node_id == "map")
        .collect();
    assert_eq!(maps.len(), 2);
    let children: std::collections::BTreeSet<_> = maps
        .iter()
        .flat_map(|n| s.fan_out_children(&n.id, 1).unwrap())
        .collect();
    assert_eq!(children.len(), 4);
    let totals = s.flow_metering("loop-map").unwrap();
    assert_eq!(totals.turns, 4);
    assert_eq!(totals.input_tokens.known_sum, 44);
    assert_eq!(
        s.events(Some("loop-map"))
            .unwrap()
            .iter()
            .filter(|x| x.kind == "LoopSessionTransfer")
            .count(),
        0
    );
    drop(s);
    e.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cli_kill_after_transfer_restores_current_round_and_completed_roles_once() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let input = dir.path().join("input.json");
    fs::write(
        &input,
        serde_json::to_vec(&json!({"structured":{"n":0}})).unwrap(),
    )
    .unwrap();
    let executable = env!("CARGO_BIN_EXE_acpflow");
    let mut process = tokio::process::Command::new(executable)
        .arg("run")
        .arg(dir.path().join("independent-loop.yaml"))
        .arg("--input")
        .arg(input)
        .arg("--db")
        .arg(&db)
        .arg("--id")
        .arg("killed-loop")
        .arg("--workspace")
        .arg(dir.path().join("workspace"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for expected in ["a:0", "b:0"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        peer.command(json!({"op":"success"}));
    }
    let peer = LoopPeer::accept(&listener).await;
    assert_eq!(peer.hello["prompt"], "a:1");
    process.start_kill().unwrap();
    process.wait().await.unwrap();
    drop(peer);
    let s = Store::open_read_only(&db).unwrap();
    let completed: std::collections::BTreeMap<_, _> = s
        .nodes("killed-loop")
        .unwrap()
        .into_iter()
        .filter(|n| n.iteration == Some(1))
        .map(|n| (n.id, n.output_envelope.unwrap().as_value().unwrap()))
        .collect();
    assert_eq!(completed.len(), 3);
    drop(s);
    let mut resumed = tokio::process::Command::new(executable)
        .arg("resume")
        .arg("--db")
        .arg(&db)
        .arg("--id")
        .arg("killed-loop")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for expected in ["a:1", "b:1"] {
        let mut peer = LoopPeer::accept(&listener).await;
        assert_eq!(peer.hello["prompt"], expected);
        peer.command(json!({"op":"success"}));
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(20), resumed.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let s = Store::open_read_only(&db).unwrap();
    for (id, output) in completed {
        assert_eq!(
            s.node(&id)
                .unwrap()
                .output_envelope
                .unwrap()
                .as_value()
                .unwrap(),
            output
        );
    }
    let totals = s.flow_metering("killed-loop").unwrap();
    assert_eq!(totals.turns, 5);
    assert_eq!(totals.input_tokens.known_sum, 44);
    assert_eq!(totals.input_tokens.unknown_turns, 1);
    let events = s.events(Some("killed-loop")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "LoopSessionTransfer")
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "LoopNextIteration")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "LoopRoundClosed")
            .count(),
        1
    );
}

fn history_bytes(path: &Path) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
    let c = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    let mut tables=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let names = tables
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            assert!(
                name.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            );
            let mut query = c
                .prepare(&format!("SELECT * FROM {name} ORDER BY rowid"))
                .unwrap();
            let columns = query.column_count();
            let rows = query
                .query_map([], |r| {
                    (0..columns)
                        .map(|col| r.get::<_, rusqlite::types::Value>(col))
                        .collect()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}
#[test]
#[ignore = "requires original schema6 real fanout history at ACPFLOW_VERIFY_FANOUT_HISTORY; only a copy is upgraded"]
fn independent_schema6_real_fanout_history_preserves_every_old_table_byte_value_on_schema7() {
    use sha2::{Digest, Sha256};
    let source = std::env::var_os("ACPFLOW_VERIFY_FANOUT_HISTORY")
        .expect("declare original schema6 history path");
    let source = Path::new(&source);
    let original = fs::read(source).unwrap();
    let digest = Sha256::digest(&original);
    let c =
        rusqlite::Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        6
    );
    drop(c);
    let wal = source.with_file_name("state.db-wal");
    assert!(!wal.exists() || fs::metadata(wal).unwrap().len() == 0);
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("old-fanout.db");
    fs::write(&copy, original).unwrap();
    let before = history_bytes(&copy);
    let store = Store::open(&copy).unwrap();
    assert!(acpflow::recovery::scan(&store).is_ok());
    drop(store);
    let after = history_bytes(&copy);
    for (table, rows) in before {
        assert_eq!(
            after.iter().find(|(name, _)| name == &table).unwrap().1,
            rows,
            "changed old table {table}"
        );
    }
    assert_eq!(Sha256::digest(fs::read(source).unwrap()), digest);
}
#[test]
fn independent_schema7_migration_failure_rolls_back_new_round_table_and_old_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let mut doc = code_loop(1, "true == true");
    doc.as_object_mut().unwrap().remove("loop_region");
    doc["edges"].as_array_mut().unwrap().pop();
    let definition = load(dir.path(), &doc).unwrap();
    legacy_schema7::create_schema6(
        &db,
        "old",
        &definition,
        &json!({"n":0}),
        &dir.path().join("workspace"),
    );
    // Prove this same genuine pre-loop database passes compatibility checks
    // and migrates normally before adding the intentional second-DDL clash.
    let c = rusqlite::Connection::open(&db).unwrap();
    let control = dir.path().join("migration-control.db");
    c.execute("VACUUM INTO ?1", [control.to_str().unwrap()])
        .unwrap();
    let original = history_bytes(&db);
    let store = Store::open(&control).unwrap();
    assert!(acpflow::recovery::scan(&store).is_ok());
    drop(store);
    let migrated = history_bytes(&control);
    for (table, rows) in &original {
        assert_eq!(
            &migrated.iter().find(|(name, _)| name == table).unwrap().1,
            rows
        );
    }
    c.execute_batch("CREATE TABLE loop_role_owners(sentinel TEXT)")
        .unwrap();
    drop(c);
    let before = history_bytes(&db);
    assert!(matches!(Store::open(&db), Err(acpflow::Error::Storage)));
    assert_eq!(history_bytes(&db), before);
    let c = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        6
    );
    assert_eq!(
        c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='loop_rounds'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_cancel_after_round_authorization_before_transfer_prevents_new_owner() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let definition = roles_loop(dir.path(), listener.local_addr().unwrap().port(), false);
    let once = Arc::new(AtomicBool::new(false));
    let flag = once.clone();
    let e = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(move |event| {
            if event.kind == "LoopNextIteration" && !flag.swap(true, Ordering::SeqCst) {
                return Err(acpflow::Error::Storage);
            }
            Ok(())
        }),
    )
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    e.create(
        "cancel-before",
        &definition,
        &json!({"structured":{"n":0}}),
        &dir.path().join("workspace"),
    )
    .unwrap();
    let runner = e.clone();
    let task = tokio::spawn(async move { runner.drive("cancel-before").await });
    for _ in 0..2 {
        let mut peer = LoopPeer::accept(&listener).await;
        peer.command(json!({"op":"success"}));
    }
    assert!(matches!(task.await.unwrap(), Err(acpflow::Error::Storage)));
    e.cancel("cancel-before").unwrap();
    assert_eq!(
        e.drive("cancel-before").await.unwrap().status,
        FlowStatus::Cancelled
    );
    let s = Store::open_read_only(&db).unwrap();
    let events = s.events(Some("cancel-before")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "LoopSessionTransfer")
            .count(),
        0
    );
    assert_eq!(
        events
            .iter()
            .filter(|x| x.kind == "prompt_dispatch")
            .count(),
        2
    );
    assert_eq!(s.flow_metering("cancel-before").unwrap().turns, 2);
    drop(s);
    e.shutdown().await;
}
