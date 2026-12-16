//! Independent contract verification; no developer test helpers or fixtures.
//! Legacy cases use schema007 data. Re-computation keeps frozen secret revisions.
#[path = "support/legacy_schema7.rs"]
mod legacy_schema7;
use acpflow::{
    code::{CodeError, CodeResult, SecretProvider},
    definition::LoadedDefinition,
    engine::Engine,
    envelope::StopReason,
    recovery,
    state::{FlowStatus, NodeStatus},
    store::{Store, node_instance_id},
};
#[path = "support/independent_pool_failure_evidence.rs"]
mod independent_pool_failure_evidence;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

fn definition(dir: &Path, source: &str, extra: Value) -> LoadedDefinition {
    let mut node = json!({"id":"transform","type":"code","input":{"source":"flow.input"},"code":source,"limits":{"timeout_ms":3000}});
    for (k, v) in extra.as_object().unwrap() {
        node[k] = v.clone();
    }
    let value = json!({"acpflow_version":"1","flow":{"id":"independent","contract_version":"1"},"runtimes":{},"nodes":[node],"edges":[{"id":"entry","from":"start","to":"transform"},{"id":"exit","from":"transform","to":"end"}]});
    fs::write(dir.join("flow.yaml"), serde_json::to_vec(&value).unwrap()).unwrap();
    LoadedDefinition::load(&dir.join("flow.yaml")).unwrap()
}
fn engine(db: &Path) -> Engine {
    Engine::new(Store::open(db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
async fn run(source: &str, extra: Value) -> (tempfile::TempDir, acpflow::engine::Outcome) {
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), source, extra);
    let e = engine(&d.path().join("state.db"));
    e.create(
        "case",
        &def,
        &json!({"deep":{"number":7}}),
        &d.path().join("work"),
    )
    .unwrap();
    let out = e.drive("case").await.unwrap();
    e.shutdown().await;
    (d, out)
}
fn check_closed(d: &Path, expected: NodeStatus, reason: StopReason) {
    let s = Store::open(&d.join("state.db")).unwrap();
    recovery::scan(&s).unwrap();
    let n = s.node(&node_instance_id("case", "transform")).unwrap();
    assert_eq!(n.status, expected);
    assert_eq!(n.attempt, 1);
    assert!(n.resume_token.is_none());
    let v = n.output_envelope.unwrap();
    assert_eq!(v.stop_reason, reason);
    assert_eq!(v.text, "");
    assert!(v.artifacts.is_empty());
    assert_eq!(
        serde_json::to_value(v.usage).unwrap(),
        json!({"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0})
    );
    if reason != StopReason::EndTurn {
        assert_eq!(v.structured, Value::Null);
    }
}

#[tokio::test]
async fn strict_json_rejects_all_lossy_values_and_exotic_descriptors() {
    let rejected = [
        "return undefined;",
        "return {x:undefined};",
        "return NaN;",
        "return -Infinity;",
        "return 1n;",
        "return Symbol('x');",
        "return ()=>0;",
        "return Promise.resolve(1);",
        "let o={};o.self=o;return o;",
        "return [1,,3];",
        "return {get x(){throw 'descriptor invoked';}};",
        "return {toJSON(){return 1;}};",
        "return Object.defineProperty({},'x',{value:1});",
        "return {[Symbol('s')]:1};",
        "return Object.assign([1],{extra:2});",
        "return new Map();",
        "return Object.setPrototypeOf(new Uint8Array(2),Object.prototype);",
        "return Object.create({x:1});",
        "return new Proxy({}, {ownKeys(){while(true){}}});",
        "let p=Proxy.revocable({},{});p.revoke();return {nested:p.proxy};",
        "let a=null;for(let i=0;i<66;i++)a=[a];return a;",
    ];
    for source in rejected {
        let (d, o) = run(source, json!({})).await;
        assert_eq!(o.status, FlowStatus::Failed, "{source}");
        check_closed(d.path(), NodeStatus::Failed, StopReason::Error);
    }
}

#[tokio::test]
async fn trusted_encoding_aliases_null_prototype_and_frozen_input() {
    let (d,o)=run("JSON.stringify=()=>{throw 'untrusted'};let shared={n:2};let o=Object.create(null);o.values=[shared,shared,null,true,1.5];o.frozen=Object.isFrozen(input)&&Object.isFrozen(input.deep)&&Object.isFrozen(secrets)&&Object.isFrozen(artifacts);return o;",json!({})).await;
    assert_eq!(o.status, FlowStatus::Succeeded);
    assert_eq!(
        o.output.unwrap().structured,
        json!({"values":[{"n":2},{"n":2},null,true,1.5],"frozen":true})
    );
    check_closed(d.path(), NodeStatus::Succeeded, StopReason::EndTurn);
}

#[tokio::test]
async fn absent_host_capabilities_and_new_vm_per_node() {
    let (_,o)=run("return [typeof fetch,typeof process,typeof require,typeof Deno,typeof console,typeof Date,typeof performance,typeof readFile,typeof setTimeout];",json!({})).await;
    assert_eq!(
        o.output.unwrap().structured,
        json!([
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined"
        ])
    );
    let (_, o) = run("return Math.random();", json!({})).await;
    assert_eq!(o.status, FlowStatus::Failed);
    let d = tempfile::tempdir().unwrap();
    let mut v = serde_json::from_slice::<Value>(&{
        let _ = definition(
            d.path(),
            "globalThis.prior=42;return {n:input.deep.number};",
            json!({}),
        );
        fs::read(d.path().join("flow.yaml")).unwrap()
    })
    .unwrap();
    v["nodes"].as_array_mut().unwrap().push(json!({"id":"last","type":"code","input":{"source":"nodes.transform.output"},"code":"return {n:input.structured.n+1, prior:typeof prior, envelope:input.stop_reason};","limits":{"timeout_ms":3000}}));
    v["edges"] = json!([{"id":"entry","from":"start","to":"transform"},{"id":"next","from":"transform","to":"last"},{"id":"done","from":"last","to":"end"}]);
    fs::write(d.path().join("flow.yaml"), serde_json::to_vec(&v).unwrap()).unwrap();
    let def = LoadedDefinition::load(&d.path().join("flow.yaml")).unwrap();
    let e = engine(&d.path().join("state.db"));
    e.create(
        "case",
        &def,
        &json!({"deep":{"number":7}}),
        &d.path().join("work"),
    )
    .unwrap();
    let out = e.drive("case").await.unwrap();
    assert_eq!(
        out.output.unwrap().structured,
        json!({"n":8,"prior":"undefined","envelope":"end_turn"})
    );
    e.shutdown().await;
}

struct Provider {
    value: String,
    calls: Mutex<Vec<String>>,
}
impl SecretProvider for Provider {
    fn version(&self, name: &str) -> CodeResult<String> {
        self.calls.lock().unwrap().push(format!("version:{name}"));
        Ok("revision-A".into())
    }
    fn resolve(&self, name: &str, version: &str) -> CodeResult<String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("resolve:{name}:{version}"));
        if version != "revision-A" {
            return Err(CodeError::ProviderMissing);
        }
        Ok(self.value.clone())
    }
}
#[tokio::test]
async fn secret_output_keys_escapes_numbers_exceptions_never_persist() {
    for (value, source) in [
        (
            "independent-canary-847261",
            "return {nested:[secrets.DECLARED]};",
        ),
        (
            "independent-canary-847261",
            "return {[secrets.DECLARED]:1};",
        ),
        ("847261985173", "return Number(secrets.DECLARED);"),
        (
            "independent-canary-847261",
            "throw new Error(secrets.DECLARED);",
        ),
        (
            "independent-canary-847261",
            "return JSON.parse(JSON.stringify(secrets.DECLARED));",
        ),
        (
            "independent-quote-\"-slash-\\-line-\n-847261",
            "return JSON.parse(JSON.stringify({escaped:secrets.DECLARED}));",
        ),
    ] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(d.path(), source, json!({"secrets":["DECLARED"]}));
        let provider = Arc::new(Provider {
            value: value.into(),
            calls: Mutex::new(vec![]),
        });
        legacy_schema7::create_engine(
            &d.path().join("state.db"),
            "case",
            &def,
            &json!({}),
            &d.path().join("work"),
        );
        let e = engine(&d.path().join("state.db")).with_secret_provider(provider.clone());
        let out = e.drive("case").await.unwrap();
        assert_eq!(out.status, FlowStatus::Failed);
        e.shutdown().await;
        {
            let calls = provider.calls.lock().unwrap();
            assert!(
                calls.len() >= 2,
                "a frozen revision must actually be resolved"
            );
            assert_eq!(calls[0], "version:DECLARED");
            // Trusted lease loss may recompute within the original allowance.
            // Every episode must use the same revision, never version again.
            assert!(
                calls[1..]
                    .iter()
                    .all(|call| call == "resolve:DECLARED:revision-A")
            );
        }
        check_closed(d.path(), NodeStatus::Failed, StopReason::Error);
        let db = rusqlite::Connection::open(d.path().join("state.db")).unwrap();
        for (table, column) in [
            ("node_instances", "input_snapshot"),
            ("node_instances", "output_envelope"),
            ("event_log", "payload"),
            ("code_runs", "ledger_json"),
        ] {
            let mut q = db
                .prepare(&format!("SELECT {column} FROM {table}"))
                .unwrap();
            for raw in q.query_map([], |r| r.get::<_, Option<String>>(0)).unwrap() {
                assert!(!raw.unwrap().unwrap_or_default().contains(value));
            }
        }
    }
}

#[tokio::test]
async fn provider_missing_short_oversized_rejected_before_spawn() {
    for secret in [None, Some("short".to_string()), Some("v".repeat(16385))] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(d.path(), "return 1;", json!({"secrets":["DECLARED"]}));
        legacy_schema7::create_engine(
            &d.path().join("state.db"),
            "case",
            &def,
            &json!({}),
            &d.path().join("work"),
        );
        let e = engine(&d.path().join("state.db"));
        let e = if let Some(value) = secret {
            e.with_secret_provider(Arc::new(Provider {
                value,
                calls: Mutex::new(vec![]),
            }))
        } else {
            e
        };
        assert_eq!(e.drive("case").await.unwrap().status, FlowStatus::Failed);
        e.shutdown().await;
        let s = Store::open(&d.path().join("state.db")).unwrap();
        assert!(
            !s.events(None)
                .unwrap()
                .iter()
                .any(|e| e.kind == "CodeWorkerOwned")
        );
        check_closed(d.path(), NodeStatus::Failed, StopReason::Error);
    }
}

#[tokio::test]
async fn artifact_regular_utf8_limits_and_directory_are_enforced() {
    for (name, bytes, success) in [
        ("valid", b"sample data".to_vec(), true),
        ("invalid", vec![255, 254], false),
        ("oversize", vec![65; 262145], false),
        ("directory", vec![], false),
    ] {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("work")).unwrap();
        let target = d.path().join("work/item");
        if name == "directory" {
            fs::create_dir(target).unwrap()
        } else {
            fs::write(target, bytes).unwrap()
        }
        let def = definition(
            d.path(),
            "return {content:artifacts.file,missing:typeof artifacts.undeclared,frozen:Object.isFrozen(artifacts)};",
            json!({"artifacts":{"file":{"path":"item"}}}),
        );
        let e = engine(&d.path().join("state.db"));
        e.create("case", &def, &json!({}), &d.path().join("work"))
            .unwrap();
        let o = e.drive("case").await.unwrap();
        e.shutdown().await;
        if success {
            assert_eq!(
                o.output.unwrap().structured,
                json!({"content":"sample data","missing":"undefined","frozen":true})
            );
        } else {
            assert_eq!(o.status, FlowStatus::Failed);
            check_closed(d.path(), NodeStatus::Failed, StopReason::Error);
        }
    }
}

#[tokio::test]
async fn native_operation_recursion_memory_output_and_cancel_are_bounded() {
    for (source, limits) in [
        ("while(true){}", json!({"timeout_ms":150})),
        (
            "return JSON.parse('['+'0,'.repeat(16000000)+'0]');",
            json!({"timeout_ms":150,"memory_mb":256}),
        ),
        (
            "function f(){return f()}return f();",
            json!({"timeout_ms":3000,"stack_kb":64}),
        ),
        (
            "let a=[];while(true)a.push(new Array(10000).fill('memory'));",
            json!({"timeout_ms":3000,"memory_mb":8}),
        ),
        (
            "return 'large'.repeat(100);",
            json!({"timeout_ms":3000,"output_bytes":50}),
        ),
    ] {
        let t = std::time::Instant::now();
        let (d, o) = run(source, json!({"limits":limits})).await;
        assert_eq!(o.status, FlowStatus::Failed);
        assert!(t.elapsed().as_secs() < 10);
        check_closed(d.path(), NodeStatus::Failed, StopReason::Error);
    }
    let d = tempfile::tempdir().unwrap();
    let def = definition(
        d.path(),
        "while(true){}",
        json!({"limits":{"timeout_ms":5000}}),
    );
    let e = Arc::new(engine(&d.path().join("state.db")));
    e.create("case", &def, &json!({}), &d.path().join("work"))
        .unwrap();
    let task = {
        let e = e.clone();
        tokio::spawn(async move { e.drive("case").await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    e.cancel("case").unwrap();
    assert_eq!(task.await.unwrap().unwrap().status, FlowStatus::Cancelled);
    e.shutdown().await;
    check_closed(d.path(), NodeStatus::Cancelled, StopReason::Cancelled);
}

#[tokio::test]
async fn invalid_definition_boundaries_are_validation_errors() {
    for extra in [
        json!({"limits":{"timeout_ms":0}}),
        json!({"limits":{"timeout_ms":60001}}),
        json!({"limits":{"memory_mb":7}}),
        json!({"limits":{"stack_kb":513}}),
        json!({"limits":{"output_bytes":1048577}}),
        json!({"limits":{"retry":{}}}),
        json!({"limits":{"budget":1}}),
        json!({"input":{"source":"nodes.missing.output"}}),
        json!({"input":{"source":"flow.input.x"}}),
        json!({"artifacts":{"x":{"path":"../outside"}}}),
        json!({"artifacts":{"x":{"path":"C:/outside"}}}),
    ] {
        let d = tempfile::tempdir().unwrap();
        let _ = definition(d.path(), "return 1", json!({}));
        let p = d.path().join("flow.yaml");
        let mut v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        for (k, x) in extra.as_object().unwrap() {
            v["nodes"][0][k] = x.clone();
        }
        fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(LoadedDefinition::load(&p).is_err(), "{extra}");
    }
    for capacity in [0, 17, usize::MAX] {
        let d = tempfile::tempdir().unwrap();
        assert!(
            engine(&d.path().join("state.db"))
                .with_code_concurrency(capacity)
                .is_err()
        );
    }
}

#[tokio::test]
async fn failed_output_and_ledger_projection_tampering_are_detected() {
    for target in ["output", "ledger"] {
        let (d, o) = run("throw 'user-controlled failure';", json!({})).await;
        assert_eq!(o.status, FlowStatus::Failed);
        let db = rusqlite::Connection::open(d.path().join("state.db")).unwrap();
        if target == "output" {
            db.execute("UPDATE node_instances SET output_envelope=json_set(output_envelope,'$.structured','forged')",[]).unwrap();
        } else {
            db.execute(
                "UPDATE code_runs SET ledger_json=json_set(ledger_json,'$.spent_ms',0)",
                [],
            )
            .unwrap();
        }
        drop(db);
        let s = Store::open(&d.path().join("state.db")).unwrap();
        assert!(recovery::scan(&s).is_err(), "{target}");
    }
}

#[tokio::test]
async fn frozen_provider_reference_survives_rotation_and_missing_version_fails() {
    struct Rotated {
        calls: Mutex<Vec<String>>,
        missing: bool,
    }
    impl SecretProvider for Rotated {
        fn version(&self, _: &str) -> CodeResult<String> {
            panic!("resume must never reselect latest version")
        }
        fn resolve(&self, name: &str, version: &str) -> CodeResult<String> {
            assert_eq!(name, "DECLARED");
            self.calls.lock().unwrap().push(version.into());
            if self.missing {
                Err(CodeError::ProviderMissing)
            } else {
                Ok("old-revision-private-value".into())
            }
        }
    }
    for missing in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(
            d.path(),
            "return {length:secrets.DECLARED.length};",
            json!({"secrets":["DECLARED"]}),
        );
        let workspace = d.path().join("work");
        fs::create_dir(&workspace).unwrap();
        legacy_schema7::create(
            &d.path().join("state.db"),
            "case",
            &def,
            &json!({}),
            &workspace,
        );
        let mut store = Store::open(&d.path().join("state.db")).unwrap();
        let acpflow::definition::Node::Code(code) = &def.definition.nodes[0] else {
            panic!()
        };
        let initial = Provider {
            value: "old-revision-private-value".into(),
            calls: Mutex::new(vec![]),
        };
        let frozen =
            acpflow::code::frozen::FrozenInputs::prepare(code, json!({}), &workspace, &initial);
        store
            .start_node(
                &node_instance_id("case", "transform"),
                &serde_json::to_string(&frozen).unwrap(),
            )
            .unwrap();
        drop(store);
        let rotated = Arc::new(Rotated {
            calls: Mutex::new(vec![]),
            missing,
        });
        let e = engine(&d.path().join("state.db")).with_secret_provider(rotated.clone());
        let o = e.drive("case").await.unwrap();
        e.shutdown().await;
        // One lookup precedes each episode, including a trusted lease retry.
        // A missing revision fails on the first lookup, before any episode.
        let store = Store::open(&d.path().join("state.db")).unwrap();
        recovery::scan(&store).unwrap();
        let id = node_instance_id("case", "transform");
        assert_eq!(store.node(&id).unwrap().attempt, 1);
        let ledger = store.code_ledger(&id).unwrap().unwrap();
        let episodes = ledger.episode_count as usize;
        let events = store.events(Some("case")).unwrap();
        let mut closes = events
            .iter()
            .filter(|event| event.kind == "CodeEpisodeClosed")
            .map(|event| &event.payload["code_control"]["change"]["decision"]["decision"]);
        let calls = rotated.calls.lock().unwrap();
        if missing {
            assert_eq!(episodes, 0);
            assert_eq!(*calls, ["revision-A"]);
        } else {
            assert!(episodes > 0);
            assert_eq!(*calls, vec!["revision-A"; episodes]);
            for _ in 1..episodes {
                assert_eq!(closes.next().unwrap(), "retry");
            }
            assert_eq!(closes.next().unwrap(), "success");
        }
        assert!(closes.next().is_none());
        assert_eq!(
            o.status,
            if missing {
                FlowStatus::Failed
            } else {
                FlowStatus::Succeeded
            }
        );
    }
}

#[tokio::test]
async fn success_failure_and_cancel_envelope_transactions_rollback_together() {
    for (source, cancel) in [
        ("return 1;", false),
        ("throw 'classified';", false),
        ("return 1;", true),
    ] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(d.path(), source, json!({}));
        let dbpath = d.path().join("state.db");
        let e = engine(&dbpath);
        e.create("case", &def, &json!({}), &d.path().join("work"))
            .unwrap();
        let db = rusqlite::Connection::open(&dbpath).unwrap();
        db.execute_batch("CREATE TRIGGER independent_abort_output BEFORE UPDATE OF output_envelope ON node_instances WHEN NEW.output_envelope IS NOT NULL BEGIN SELECT RAISE(ABORT,'independent transaction probe'); END;").unwrap();
        let rejected = if cancel {
            e.cancel("case").is_err()
        } else {
            e.drive("case").await.is_err()
        };
        assert!(rejected);
        let s = Store::open(&dbpath).unwrap();
        assert_eq!(s.flow("case").unwrap().status, FlowStatus::Running);
        assert!(
            s.node(&node_instance_id("case", "transform"))
                .unwrap()
                .output_envelope
                .is_none()
        );
        assert!(!s.events(None).unwrap().iter().any(|v| matches!(
            v.kind.as_str(),
            "NodeComplete" | "NodeFailed" | "CancelRequested"
        )));
        recovery::scan(&s).unwrap();
        drop(s);
        db.execute_batch("DROP TRIGGER independent_abort_output;")
            .unwrap();
        if cancel {
            e.cancel("case").unwrap();
        } else {
            e.drive("case").await.unwrap();
        }
        e.shutdown().await;
        check_closed(
            d.path(),
            if cancel {
                NodeStatus::Cancelled
            } else if source.contains("throw") {
                NodeStatus::Failed
            } else {
                NodeStatus::Succeeded
            },
            if cancel {
                StopReason::Cancelled
            } else if source.contains("throw") {
                StopReason::Error
            } else {
                StopReason::EndTurn
            },
        );
    }
}

#[tokio::test]
async fn skipped_ancestor_cannot_supply_output_and_gate_is_not_a_source() {
    let d = tempfile::tempdir().unwrap();
    let _ = definition(d.path(), "return {x:1};", json!({}));
    let p = d.path().join("flow.yaml");
    let mut v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    v["nodes"].as_array_mut().unwrap().extend([
    json!({"id":"route","type":"gate","input":{"source":"nodes.transform.output"},"default_edge":"direct","fallback_edge":"direct"}),
    json!({"id":"skipped","type":"code","input":{"source":"flow.input"},"code":"return 3;"}),
    json!({"id":"dependent","type":"code","input":{"source":"nodes.skipped.output"},"code":"return input;"})]);
    v["edges"] = json!([{"id":"entry","from":"start","to":"transform"},{"id":"route","from":"transform","to":"route"},{"id":"side","from":"route","to":"skipped","when":"structured.x == 2"},{"id":"direct","from":"route","to":"dependent"},{"id":"join","from":"skipped","to":"dependent"},{"id":"done","from":"dependent","to":"end"}]);
    fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let def = LoadedDefinition::load(&p).unwrap();
    let e = engine(&d.path().join("state.db"));
    e.create("case", &def, &json!({}), &d.path().join("work"))
        .unwrap();
    assert_eq!(e.drive("case").await.unwrap().status, FlowStatus::Failed);
    e.shutdown().await;
    let s = Store::open(&d.path().join("state.db")).unwrap();
    recovery::scan(&s).unwrap();
    let n = s.node(&node_instance_id("case", "dependent")).unwrap();
    assert_eq!(n.status, NodeStatus::Failed);
    assert_eq!(n.output_envelope.unwrap().structured, Value::Null);
    assert!(
        s.events(None)
            .unwrap()
            .iter()
            .any(|v| v.kind == "NodeFailed" && v.payload["reason"] == "input_missing")
    );
    v["nodes"][3]["input"]["source"] = json!("nodes.route.output");
    fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(LoadedDefinition::load(&p).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(windows, ignore = "Windows timing qualification; see docs/m2-1.2.md")]
async fn per_engine_code_pool_is_bounded_and_releases_after_failures() {
    for capacity in [1, 2, 16] {
        let d = tempfile::tempdir().unwrap();
        let def = definition(
            d.path(),
            "let x=0;for(let i=0;i<200000;i++)x+=i;return x;",
            json!({}),
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let e = Arc::new(
            Engine::new(
                Store::open(&d.path().join("state.db")).unwrap(),
                Arc::new(move |event| {
                    sink.lock().unwrap().push(event.clone());
                    Ok(())
                }),
            )
            .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"))
            .with_code_concurrency(capacity)
            .unwrap(),
        );
        let mut tasks = vec![];
        for i in 0..5 {
            let id = format!("pool{i}");
            e.create(&id, &def, &json!({}), &d.path().join(format!("work{i}")))
                .unwrap();
            let task_e = e.clone();
            let task_id = id.clone();
            tasks.push((
                task_id,
                tokio::spawn(async move { task_e.drive(&id).await.map(|outcome| outcome.status) }),
            ));
        }
        // Join every drive before assertions, then wait for Engine shutdown.
        // A failed task must not strand the other four tasks or lose their evidence.
        let mut joined = Vec::new();
        for (id, task) in tasks {
            joined.push((id, task.await));
        }
        e.shutdown().await;
        let outcomes: Vec<Value> = joined
            .iter()
            .map(|(id, result)| {
                let outcome = match result {
                    Ok(Ok(status)) => json!({"status":status}),
                    Ok(Err(acpflow::Error::Code(reason))) => json!({"driver_code_error":reason}),
                    Ok(Err(_)) => json!({"driver_error":true}),
                    Err(_) => json!({"join_error":true}),
                };
                json!({"flow":id,"outcome":outcome})
            })
            .collect();
        let evidence = independent_pool_failure_evidence::capture(
            &d.path().join("state.db"),
            capacity,
            &outcomes,
        )
        .expect("bounded machine evidence capture failed after all joins/shutdown");
        for (id, task) in joined {
            let status = match task {
                Ok(Ok(status)) => status,
                Ok(Err(_)) => panic!("capacity={capacity} flow={id}; drive_error; {evidence}"),
                Err(_) => panic!("capacity={capacity} flow={id}; join_error; {evidence}"),
            };
            assert_eq!(
                status,
                FlowStatus::Succeeded,
                "capacity={capacity} flow={id}; {evidence}",
            );
        }
        let mut active = std::collections::BTreeSet::new();
        let mut outstanding =
            std::collections::BTreeMap::<String, std::collections::BTreeSet<u64>>::new();
        let mut max = 0;
        let s = Store::open(&d.path().join("state.db")).unwrap();
        for ev in seen.lock().unwrap().iter() {
            if ev.kind == "CodeWorkerOwned" {
                assert!(active.insert(ev.node_instance_id.clone().unwrap()));
                max = max.max(active.len());
            }
            if ev.kind == "CodeEpisodeStarted" {
                let slots = outstanding
                    .entry(ev.node_instance_id.clone().unwrap())
                    .or_default();
                assert!(slots.is_empty());
                let slices = ev.payload["code_control"]["change"]["slices"]
                    .as_array()
                    .unwrap();
                assert!(!slices.is_empty() && slices.len() <= 2);
                for slice in slices {
                    assert!(slots.insert(slice["seq"].as_u64().unwrap()));
                }
            }
            if ev.kind == "CodeSliceReserved" {
                outstanding
                    .entry(ev.node_instance_id.clone().unwrap())
                    .or_default()
                    .insert(
                        ev.payload["code_control"]["change"]["slice"]["seq"]
                            .as_u64()
                            .unwrap(),
                    );
            }
            if ev.kind == "CodeSliceSettled" {
                let id = ev.node_instance_id.as_ref().unwrap();
                let slots = outstanding.get_mut(id).unwrap();
                slots.remove(
                    &ev.payload["code_control"]["change"]["seq"]
                        .as_u64()
                        .unwrap(),
                );
                if slots.is_empty() && ev.payload["code_control"]["change"]["reaped"] == true {
                    active.remove(id);
                }
            }
            if matches!(
                ev.kind.as_str(),
                "CodeEpisodeClosed" | "CodeEpisodeRecovered"
            ) {
                let id = ev.node_instance_id.as_ref().unwrap();
                outstanding.get_mut(id).unwrap().clear();
                active.remove(id);
            }
            assert_ne!(ev.kind, "SessionReady");
        }
        assert!(max <= capacity && max > 0);
        assert!(active.is_empty());
        assert!(outstanding.values().all(|slices| slices.is_empty()));
        recovery::scan(&s).unwrap();
    }
}

#[tokio::test]
async fn frozen_output_schema_and_input_serialized_limit_fail_before_success() {
    let d = tempfile::tempdir().unwrap();
    fs::write(
        d.path().join("schema.json"),
        r#"{"type":"integer","minimum":10}"#,
    )
    .unwrap();
    let def = definition(
        d.path(),
        "return 9;",
        json!({"output_contract":{"schema_ref":"./schema.json"}}),
    );
    fs::write(d.path().join("schema.json"), "true").unwrap();
    let e = engine(&d.path().join("state.db"));
    e.create("case", &def, &json!({}), &d.path().join("work"))
        .unwrap();
    assert_eq!(e.drive("case").await.unwrap().status, FlowStatus::Failed);
    e.shutdown().await;
    check_closed(d.path(), NodeStatus::Failed, StopReason::Error);
    let s = Store::open(&d.path().join("state.db")).unwrap();
    assert!(
        s.events(None)
            .unwrap()
            .iter()
            .any(|v| v.kind == "NodeFailed" && v.payload["reason"] == "schema")
    );
    let d = tempfile::tempdir().unwrap();
    let def = definition(d.path(), "return 1;", json!({}));
    let e = engine(&d.path().join("state.db"));
    e.create(
        "case",
        &def,
        &json!({"large":"x".repeat(1048576)}),
        &d.path().join("work"),
    )
    .unwrap();
    assert_eq!(e.drive("case").await.unwrap().status, FlowStatus::Failed);
    e.shutdown().await;
    let s = Store::open(&d.path().join("state.db")).unwrap();
    assert!(
        s.events(None)
            .unwrap()
            .iter()
            .any(|v| v.kind == "NodeFailed" && v.payload["reason"] == "input_limit")
    );
    assert!(
        s.code_ledger(&node_instance_id("case", "transform"))
            .unwrap()
            .is_none()
    );
}

#[cfg(windows)]
#[test]
fn artifact_junction_and_concurrent_parent_replacement_fail_closed() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("workspace");
    let outside = d.path().join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("item"), "outside-canary-must-not-be-read").unwrap();
    fs::create_dir(root.join("slot")).unwrap();
    fs::write(root.join("slot/item"), "allowed snapshot").unwrap();
    let junction = root.join("parked-junction");
    let create = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(create.status.success(), "junction fixture creation failed");
    let def = definition(
        d.path(),
        "return artifacts.file;",
        json!({"artifacts":{"file":{"path":"parked-junction/item"}}}),
    );
    let acpflow::definition::Node::Code(code) = &def.definition.nodes[0] else {
        panic!()
    };
    assert_eq!(
        acpflow::code::frozen::FrozenInputs::prepare(
            code,
            json!({}),
            &root,
            &acpflow::code::DenySecrets
        )
        .preparation_error,
        Some(CodeError::InvalidArtifact)
    );
    let def = definition(
        d.path(),
        "return artifacts.file;",
        json!({"artifacts":{"file":{"path":"slot/item"}}}),
    );
    let acpflow::definition::Node::Code(code) = &def.definition.nodes[0] else {
        panic!()
    };
    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag = running.clone();
    let race_root = root.clone();
    let swapped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = swapped.clone();
    let racer = std::thread::spawn(move || {
        let slot = race_root.join("slot");
        let parked_real = race_root.join("parked-real");
        let parked_link = race_root.join("parked-junction");
        while flag.load(std::sync::atomic::Ordering::Relaxed) {
            if fs::rename(&slot, &parked_real).is_err() {
                std::thread::yield_now();
                continue;
            }
            if fs::rename(&parked_link, &slot).is_err() {
                let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while fs::rename(&parked_real, &slot).is_err() {
                    assert!(std::time::Instant::now() < end);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                continue;
            }
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::thread::yield_now();
            for (from, to) in [(&slot, &parked_link), (&parked_real, &slot)] {
                let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while fs::rename(from, to).is_err() {
                    assert!(std::time::Instant::now() < end);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
    });
    let mut allowed = 0;
    let mut denied = 0;
    for _ in 0..1000 {
        let snapshot = acpflow::code::frozen::FrozenInputs::prepare(
            code,
            json!({}),
            &root,
            &acpflow::code::DenySecrets,
        );
        if snapshot.preparation_error.is_some() {
            denied += 1
        } else {
            allowed += 1;
            assert_eq!(snapshot.artifacts["file"].content, "allowed snapshot");
        }
    }
    running.store(false, std::sync::atomic::Ordering::Relaxed);
    racer.join().unwrap();
    assert!(swapped.load(std::sync::atomic::Ordering::Relaxed) > 0);
    assert!(allowed + denied == 1000);
    println!("artifact parent replacement: allowed={allowed} denied={denied}");
}
