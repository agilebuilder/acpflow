use acpflow::{
    Error,
    definition::LoadedDefinition,
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    recovery,
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::{Value, json};

fn definition(dir: &std::path::Path, policy: Value, retry: u32) -> LoadedDefinition {
    let document = json!({"acpflow_version":"1","flow":{"id":"failure","contract_version":"1","outputs":[{"name":"ok","from":"nodes.a.output.structured.ok"}]},"runtimes":{"r":{"command":"unused"}},"nodes":[{"id":"a","type":"agent","runtime":"r","on_failure":policy,"limits":{"retry":{"max_attempts":retry}},"input":{"template":"fixed"},"output_contract":{"structured":"none"}}],"edges":[{"id":"begin","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]});
    std::fs::write(dir.join("flow.json"), document.to_string()).unwrap();
    LoadedDefinition::load(&dir.join("flow.json")).unwrap()
}
fn failed(store: &mut Store, id: &str, class: ErrorClass) {
    store.start_node(id, "frozen").unwrap();
    store.fail_node(id, class, "synthetic_failure").unwrap();
}

#[test]
fn default_is_a_distinct_effective_fact_and_output_seals_in_same_batch() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let loaded = definition(
        dir.path(),
        json!({"default_output":{"structured":{"ok":true}}}),
        1,
    );
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("f", &loaded, &json!({}), dir.path())
        .unwrap();
    failed(&mut store, "f:a", ErrorClass::Permanent);
    let original = store
        .node("f:a")
        .unwrap()
        .raw_output_envelope()
        .unwrap()
        .to_owned();
    assert!(store.resolve_failure("f:a", &[]).unwrap());
    let physical = store.node("f:a").unwrap();
    assert_eq!(physical.status, NodeStatus::Failed);
    assert_eq!(physical.raw_output_envelope().unwrap(), original);
    assert_eq!(store.flow("f").unwrap().status, FlowStatus::Succeeded);
    assert_eq!(
        store.flow_output("f").unwrap().unwrap().structured,
        json!({"ok":true})
    );
    let resolution = store.failure_resolution("f:a").unwrap().unwrap();
    let effective: Envelope =
        serde_json::from_str(resolution.effective_envelope.as_deref().unwrap()).unwrap();
    assert_eq!(effective.stop_reason, StopReason::Error);
    assert_eq!(effective.structured_provenance.as_deref(), Some("degraded"));
    assert_eq!(effective.error_class, Some(ErrorClass::Permanent));
    let count = store.events(Some("f")).unwrap().len();
    assert!(store.resolve_failure("f:a", &[]).unwrap());
    assert_eq!(store.events(Some("f")).unwrap().len(), count);
    recovery::scan(&store).unwrap();
}

#[test]
fn retries_precede_handler_and_keep_each_failed_raw_fact() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let loaded = definition(
        dir.path(),
        json!({"default_output":{"structured":{"ok":false}}}),
        2,
    );
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("f", &loaded, &json!({}), dir.path())
        .unwrap();
    failed(&mut store, "f:a", ErrorClass::Transient);
    let first = store
        .node("f:a")
        .unwrap()
        .raw_output_envelope()
        .unwrap()
        .to_owned();
    assert!(matches!(
        store.resolve_failure("f:a", &[]),
        Err(Error::Transition)
    ));
    store.retry_node("f:a", 2).unwrap();
    recovery::scan(&store).unwrap();
    failed(&mut store, "f:a", ErrorClass::Transient);
    assert!(store.resolve_failure("f:a", &[]).unwrap());
    recovery::scan(&store).unwrap();
    let c = rusqlite::Connection::open(&db).unwrap();
    let original: String = c
        .query_row(
            "SELECT envelope FROM node_failure_facts WHERE node_instance_id='f:a' AND attempt=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(original, first);
    assert_eq!(store.node("f:a").unwrap().attempt, 2);
}

#[test]
fn cancellation_and_known_secret_rejection_do_not_create_a_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let loaded = definition(
        dir.path(),
        json!({"default_output":{"structured":{"ok":"fixture-secret-value"}}}),
        1,
    );
    let mut store = Store::open(&dir.path().join("state.db")).unwrap();
    store
        .create_flow("cancel", &loaded, &json!({}), dir.path())
        .unwrap();
    failed(&mut store, "cancel:a", ErrorClass::Permanent);
    store
        .terminate("cancel", FlowStatus::Cancelled, "explicit")
        .unwrap();
    assert!(store.resolve_failure("cancel:a", &[]).unwrap());
    assert!(store.failure_resolution("cancel:a").unwrap().is_none());
    store
        .create_flow("guard", &loaded, &json!({}), dir.path())
        .unwrap();
    failed(&mut store, "guard:a", ErrorClass::Permanent);
    assert!(matches!(
        store.resolve_failure("guard:a", &["fixture-secret-value".into()]),
        Err(Error::Code(acpflow::code::CodeError::SecretOutput))
    ));
    assert!(store.failure_resolution("guard:a").unwrap().is_none());
    recovery::scan(&store).unwrap();
}

#[test]
fn route_uses_failure_only_edge_but_cannot_be_a_successful_output_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("route.json");
    let agent = |id: &str| json!({"id":id,"type":"agent","runtime":"r","input":{"template":"fixed"},"output_contract":{"structured":"none"}});
    let mut a = agent("a");
    a["on_failure"] = json!({"route":"failed"});
    let document = json!({"acpflow_version":"1","flow":{"id":"routing","contract_version":"1","outputs":[{"name":"bad","from":"nodes.a.output.error_class"}]},"runtimes":{"r":{"command":"unused"}},"nodes":[a,agent("b")],"edges":[{"id":"s","from":"start","to":"a"},{"id":"normal","from":"a","to":"end"},{"id":"failed","from":"a","to":"b"},{"id":"end","from":"b","to":"end"}]});
    std::fs::write(&path, document.to_string()).unwrap();
    let loaded = LoadedDefinition::load(&path).unwrap();
    let mut store = Store::open(&dir.path().join("state.db")).unwrap();
    store
        .create_flow("f", &loaded, &json!({}), dir.path())
        .unwrap();
    failed(&mut store, "f:a", ErrorClass::Permanent);
    store.resolve_failure("f:a", &[]).unwrap();
    recovery::scan(&store).unwrap();
    assert_eq!(store.flow("f").unwrap().current_node_ids, vec!["f:b"]);
    assert!(!store.completed_outputs("f").unwrap().contains_key("a"));
    store.start_node("f:b", "fixed").unwrap();
    let output = Envelope::normalize(
        EnvelopeMeta {
            node_id: "b".into(),
            attempt: 1,
            events_ref: "eventlog://b".into(),
            started_at: "start".into(),
            finished_at: "finish".into(),
        },
        "ok".into(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap();
    store.complete_node("f:b", &output).unwrap();
    store.advance("f:b", "end", json!({})).unwrap();
    assert_eq!(store.flow("f").unwrap().status, FlowStatus::Failed);
    recovery::scan(&store).unwrap();
}

#[tokio::test]
async fn real_code_default_is_next_round_input_without_changing_failed_seal() {
    use acpflow::engine::Engine;
    use std::sync::{Arc, Mutex};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let document = json!({"acpflow_version":"1","flow":{"id":"loop-fallback","contract_version":"1","outputs":[{"name":"ok","from":"nodes.work.output.structured.ok"}]},"runtimes":{"unused":{"command":"unused"}},"nodes":[{"id":"work","type":"code","input":{"source":"flow.input"},"code":"if (!input.structured) throw new Error('first round'); return {ok: input.structured.ok === false};","on_failure":{"default_output":{"structured":{"ok":false}}}}],"edges":[{"id":"begin","from":"start","to":"work"},{"id":"success","from":"work","to":"end"},{"id":"exhausted","from":"work","to":"end"}],"loop_region":{"id":"revise","max_iterations":2,"body":["nodes.work"],"exit_gate":"nodes.work.output.structured.ok == true","on_exhausted":"exhausted"}});
    std::fs::write(dir.path().join("flow.json"), document.to_string()).unwrap();
    let loaded = LoadedDefinition::load(&dir.path().join("flow.json")).unwrap();
    let before = Arc::new(Mutex::new(None::<(String, String)>));
    let captured = before.clone();
    let observed_db = db.clone();
    let observer = Arc::new(move |event: &acpflow::event::Event| {
        if event.kind == "NodeFailed" {
            let c = rusqlite::Connection::open(&observed_db).unwrap();
            let row:(String,String)=c.query_row("SELECT c.ledger_json,n.output_envelope FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.id=?1",[event.node_instance_id.as_deref().unwrap()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            *captured.lock().unwrap() = Some(row);
        }
        Ok(())
    });
    let engine = Engine::new(Store::open(&db).unwrap(), observer).with_code_worker(
        std::path::Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker")),
    );
    engine
        .create("real", &loaded, &json!({"seed":true}), dir.path())
        .unwrap();
    let result = engine.drive("real").await.unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    assert_eq!(result.output.unwrap().structured, json!({"ok":true}));
    let store = Store::open(&db).unwrap();
    recovery::scan(&store).unwrap();
    let c = rusqlite::Connection::open(&db).unwrap();
    let after:(String,String)=c.query_row("SELECT c.ledger_json,n.output_envelope FROM code_runs c JOIN node_instances n ON n.id=c.node_instance_id WHERE n.node_id='@loop/revise/1/work'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(before.lock().unwrap().as_ref().unwrap(), &after);
    let second = store
        .nodes("real")
        .unwrap()
        .into_iter()
        .find(|n| n.iteration == Some(2))
        .unwrap();
    let snapshot: Value = serde_json::from_str(second.input_snapshot.as_ref().unwrap()).unwrap();
    assert_eq!(snapshot["input"]["stop_reason"], "code_error");
    assert_eq!(snapshot["input"]["structured_provenance"], "degraded");
    assert_eq!(snapshot["input"]["structured"], json!({"ok":false}));
    assert!(snapshot["input"].get("seed").is_none());
}

fn role_definition(dir: &std::path::Path, max: u32) -> LoadedDefinition {
    let document = json!({"acpflow_version":"1","flow":{"id":"role","contract_version":"1"},"runtimes":{"r":{"command":"never-spawn-in-store-model"}},"nodes":[{"id":"role","type":"agent","runtime":"r","input":{"template":"fixed"},"output_contract":{"structured":"none"},"on_failure":{"default_output":{"structured":{"ok":false}}}}],"edges":[{"id":"s","from":"start","to":"role"},{"id":"ok","from":"role","to":"end"},{"id":"exhausted","from":"role","to":"end"}],"loop_region":{"id":"r","max_iterations":max,"body":["nodes.role"],"exit_gate":"nodes.role.output.structured.ok == true","on_exhausted":"exhausted"}});
    std::fs::write(dir.join("role.json"), document.to_string()).unwrap();
    LoadedDefinition::load(&dir.join("role.json")).unwrap()
}
fn role_success(store: &mut Store, id: &str, ok: bool) {
    let node = store.node(id).unwrap();
    let mut output = Envelope::normalize(
        EnvelopeMeta {
            node_id: "role".into(),
            attempt: node.attempt,
            events_ref: "eventlog://role".into(),
            started_at: node.started_at.unwrap(),
            finished_at: "finish".into(),
        },
        String::new(),
        StopReason::EndTurn,
        Usage::default(),
        None,
    )
    .unwrap();
    output.structured = json!({"ok":ok});
    store.complete_node(id, &output).unwrap();
}

#[tokio::test]
async fn failed_role_rebuild_preserves_old_hint_and_one_current_owner() {
    use acpflow::engine::Engine;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let definition = role_definition(dir.path(), 2);
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("f", &definition, &json!({}), dir.path())
        .unwrap();
    let first = "f:@loop/r/1/role";
    let second = "f:@loop/r/2/role";
    store.start_node(first, "first").unwrap();
    store.set_session(first, "first-private-hint", 3).unwrap();
    store
        .fail_node(first, ErrorClass::Permanent, "failed_prompt")
        .unwrap();
    store.resolve_failure(first, &[]).unwrap();
    recovery::scan(&store).unwrap();
    store.start_node(second, "second").unwrap();
    let generation = store.latest_sequence().unwrap() as u64 + 1;
    store
        .set_session(second, "fresh-private-hint", generation)
        .unwrap();
    role_success(&mut store, second, true);
    recovery::scan(&store).unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())));
    assert_eq!(
        engine.drive("f").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let store = Store::open(&db).unwrap();
    let events = store.events(Some("f")).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "LoopSessionRebuilt")
            .count(),
        1
    );
    assert!(!events.iter().any(|e| e.kind == "LoopSessionTransfer"));
    assert_eq!(
        store.node(first).unwrap().resume_token.as_deref(),
        Some("first-private-hint")
    );
    let c = rusqlite::Connection::open(&db).unwrap();
    let owners: i64 = c
        .query_row("SELECT COUNT(*) FROM loop_role_owners", [], |r| r.get(0))
        .unwrap();
    assert_eq!(owners, 1);
    let historical: String = c
        .query_row("SELECT resume_token FROM loop_session_history", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(historical, "first-private-hint");
    let pending: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM loop_role_reset_fences WHERE consumed_event_id IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0);
    recovery::scan(&store).unwrap();
}

#[tokio::test]
async fn failure_before_ready_fences_an_earlier_successful_owner() {
    use acpflow::engine::Engine;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let definition = role_definition(dir.path(), 3);
    let mut store = Store::open(&db).unwrap();
    store
        .create_flow("f", &definition, &json!({}), dir.path())
        .unwrap();
    let first = "f:@loop/r/1/role";
    let second = "f:@loop/r/2/role";
    let third = "f:@loop/r/3/role";
    store.start_node(first, "first").unwrap();
    store.set_session(first, "healthy-first-hint", 3).unwrap();
    role_success(&mut store, first, false);
    let stop = Engine::new(
        store,
        Arc::new(|event| {
            if event.kind == "LoopNextIteration" {
                Err(Error::Configuration)
            } else {
                Ok(())
            }
        }),
    );
    assert!(matches!(stop.drive("f").await, Err(Error::Configuration)));
    drop(stop);
    let mut store = Store::open(&db).unwrap();
    assert_eq!(store.flow("f").unwrap().current_node_ids, vec![second]);
    store.start_node(second, "second").unwrap();
    store
        .fail_node(second, ErrorClass::Permanent, "before_ready")
        .unwrap();
    store.resolve_failure(second, &[]).unwrap();
    recovery::scan(&store).unwrap();
    assert_eq!(store.node(first).unwrap().status, NodeStatus::Succeeded);
    assert!(store.node(second).unwrap().resume_token.is_none());
    store.start_node(third, "third").unwrap();
    let generation = store.latest_sequence().unwrap() as u64 + 1;
    store
        .set_session(third, "fresh-third-hint", generation)
        .unwrap();
    role_success(&mut store, third, true);
    let engine = Engine::new(store, Arc::new(|_| Ok(())));
    assert_eq!(
        engine.drive("f").await.unwrap().status,
        FlowStatus::Succeeded
    );
    let store = Store::open(&db).unwrap();
    let events = store.events(Some("f")).unwrap();
    let rebuilt = events
        .iter()
        .find(|e| e.kind == "LoopSessionRebuilt")
        .unwrap();
    assert_eq!(rebuilt.payload["old_owner"]["node_instance_id"], first);
    assert_eq!(rebuilt.payload["fences"][0]["node_instance_id"], second);
    assert!(!events.iter().any(|e| e.kind == "LoopSessionTransfer"));
    recovery::scan(&store).unwrap();
}

struct Provider(
    std::sync::atomic::AtomicUsize,
    acpflow::vault::UnlockedVault,
    acpflow::vault::SecretReference,
);
impl acpflow::vault::Resolver for Provider {
    fn matches_database(&self, path: &std::path::Path) -> acpflow::Result<()> {
        self.1.matches_database(path)
    }
    fn resolve(
        &self,
        reference: &acpflow::vault::SecretReference,
    ) -> acpflow::vault::VaultResult<zeroize::Zeroizing<Vec<u8>>> {
        if reference != &self.2 {
            return Err(acpflow::vault::VaultError::Control(Error::Corrupt));
        }
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.1.resolve(reference)
    }
}
fn vault_provider(db: &std::path::Path, root: &std::path::Path) -> std::sync::Arc<Provider> {
    drop(Store::open(db).unwrap());
    let canonical = root.canonicalize().unwrap();
    let key = dunce::simplified(&canonical).join("private/keyring.json");
    let vault = acpflow::vault::Vault::new(db, &key).unwrap();
    let pass = b"public-routing-vault-fixture-password";
    vault.initialize(pass).unwrap();
    let reference = vault.register("KEY", "fixture-secret-key", pass).unwrap();
    std::sync::Arc::new(Provider(
        std::sync::atomic::AtomicUsize::new(0),
        vault.unlock(pass).unwrap(),
        reference,
    ))
}
fn secret_flow(dir: &std::path::Path, fail: bool, route: bool) -> LoadedDefinition {
    let mut node = json!({"id":"work","type":"code","input":{"source":"flow.input"},"code":"throw new Error('expected');","secrets":["KEY"]});
    let mut nodes = vec![];
    let mut edges = vec![
        json!({"id":"s","from":"start","to":"work"}),
        json!({"id":"normal","from":"work","to":"end"}),
    ];
    let output = if fail && route {
        node["on_failure"] = json!({"route":"compensate"});
        edges.push(json!({"id":"compensate","from":"work","to":"backup"}));
        edges.push(json!({"id":"end","from":"backup","to":"end"}));
        nodes.push(json!({"id":"backup","type":"code","input":{"source":"nodes.work.output"},"code":"return {ok:input.error_class === 'permanent'};"}));
        json!([{"name":"ok","from":"nodes.backup.output.structured.ok"}])
    } else if fail {
        node["on_failure"] = json!({"default_output":{"structured":{"ok":"fixture-secret-key"}}});
        json!([])
    } else {
        // Exercise the terminal guard after an explicit safe fallback. The
        // guard's security assertion must not depend on a native worker
        // successfully completing within its unchanged 500ms allowance.
        node["on_failure"] = json!({"default_output":{"structured":{"ok":true}}});
        json!([{"name":"fixture-secret-key","from":"nodes.work.output.structured.ok"}])
    };
    nodes.insert(0, node);
    let definition = json!({"acpflow_version":"1","flow":{"id":"guards","contract_version":"1","outputs":output},"runtimes":{},"nodes":nodes,"edges":edges});
    std::fs::write(dir.join("secret.json"), definition.to_string()).unwrap();
    LoadedDefinition::load(&dir.join("secret.json")).unwrap()
}
#[tokio::test]
async fn injected_secret_is_checked_on_fallback_and_terminal_mapping() {
    use acpflow::engine::Engine;
    use std::sync::{Arc, atomic::Ordering};
    for fail in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let definition = secret_flow(dir.path(), fail, false);
        let provider = vault_provider(&db, dir.path());
        let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
            .with_vault_resolver(provider.clone())
            .unwrap()
            .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
        engine
            .create("f", &definition, &json!({}), dir.path())
            .unwrap();
        let outcome = engine.drive("f").await.unwrap();
        assert_eq!(outcome.status, FlowStatus::Failed);
        assert!(outcome.output.is_none());
        assert!(provider.0.load(Ordering::SeqCst) >= 1);
        let store = Store::open(&db).unwrap();
        recovery::scan(&store).unwrap();
        assert!(
            !serde_json::to_string(&store.events(Some("f")).unwrap())
                .unwrap()
                .contains("fixture-secret-key")
        );
        assert!(
            !store
                .node("f:work")
                .unwrap()
                .raw_output_envelope()
                .unwrap()
                .contains("fixture-secret-key")
        );
        if fail {
            assert!(store.failure_resolution("f:work").unwrap().is_none());
        } else {
            assert_eq!(
                store.failure_resolution("f:work").unwrap().unwrap().action,
                "default_output"
            );
            let events = store.events(Some("f")).unwrap();
            let expected = events
                .iter()
                .any(|e| e.kind == "FlowOutputFailed" && e.payload["code"] == "secret_output");
            if !expected {
                let machine = events
                    .iter()
                    .map(|e| (&e.kind, &e.payload["code"], &e.payload["reason"]))
                    .collect::<Vec<_>>();
                let retained = dir.keep();
                panic!(
                    "terminal guard not reached; machine={machine:?}; retained={}",
                    retained.display()
                );
            }
        }
    }
}

#[tokio::test]
async fn recovered_route_does_not_require_the_original_secret_provider() {
    use acpflow::engine::Engine;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let definition = secret_flow(dir.path(), true, true);
    let provider = vault_provider(&db, dir.path());
    let engine = Engine::new(
        Store::open(&db).unwrap(),
        Arc::new(|e| {
            if e.kind == "NodeFailed" {
                Err(Error::Configuration)
            } else {
                Ok(())
            }
        }),
    )
    .with_vault_resolver(provider)
    .unwrap()
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("f", &definition, &json!({}), dir.path())
        .unwrap();
    assert!(matches!(engine.drive("f").await, Err(Error::Configuration)));
    drop(engine);
    let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())))
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    let result = engine.drive("f").await.unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    assert_eq!(result.output.unwrap().structured, json!({"ok":true}));
    recovery::scan(&Store::open(&db).unwrap()).unwrap();
}
