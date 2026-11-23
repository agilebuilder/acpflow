//! Independent frozen binding checks; no developer fixtures.
//! The implementation author adds only native test-root setup and the ordinary
//! Linux refusal check; the original binding oracles require independent review.
use acpflow::{
    Error,
    code::{CodeError, CodeResult, SecretProvider, frozen::FrozenInputs},
    definition::{LoadedDefinition, Node},
    engine::Engine,
    event::{self, Event, NewEvent},
    recovery,
    state::{FlowStatus, NodeStatus},
    store::Store,
    vault::Vault,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
const PASSWORD: &[u8] = b"public-synthetic-binding-password";
const VALUE: &str = "public-synthetic-binding-value";
#[cfg(not(target_os = "macos"))]
fn configured_native_binding_engine(engine: Engine) -> Engine {
    #[cfg(target_os = "linux")]
    {
        engine.with_agent_cgroup_root(
            std::env::var_os("ACPFLOW_TEST_AGENT_CGROUP_ROOT")
                .expect("this native test requires an explicitly delegated test cgroup root"),
        )
    }
    #[cfg(not(target_os = "linux"))]
    engine
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_binding_agent_without_explicit_native_root_fails_closed() {
    let c = Case::new();
    let mut doc = document(binding_agent("c", "DEMO_TOKEN"));
    allow(&mut doc, &["DEMO_TOKEN"]);
    let definition = load(c.dir.path(), &doc);
    // Deliberately omit the native builder even if the outer environment has
    // delegation. This exercises the ordinary installation's refusal contract.
    let engine = Engine::new(Store::open(&c.db).unwrap(), Arc::new(|_| Ok(())));
    engine
        .create("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    assert!(matches!(
        engine.drive("flow").await,
        Err(Error::Code(CodeError::IncompatibleExecutor))
    ));
    engine.shutdown().await;
    let store = Store::open(&c.db).unwrap();
    let events = store.events(Some("flow")).unwrap();
    assert!(!events.iter().any(|event| matches!(
        event.kind.as_str(),
        "AgentLaunchStarted" | "AgentLaunchAuthorized" | "process_spawned"
    )));
    assert_eq!(
        store
            .flow("flow")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes["c"]["DEMO_TOKEN"],
        c.revision
    );
    assert!(recovery::scan(&store).is_ok());
}
fn sandbox() -> tempfile::TempDir {
    let p = std::env::temp_dir().canonicalize().unwrap();
    tempfile::tempdir_in(dunce::simplified(&p)).unwrap()
}
fn agent(id: &str) -> Value {
    json!({"id":id,"type":"agent","runtime":"unused","input":{"template":"constant"},"output_contract":{"structured":"none"}})
}
fn code(id: &str, names: &[&str]) -> Value {
    json!({"id":id,"type":"code","input":{"source":"flow.input"},"code":"throw new Error('public controlled failure');","limits":{"timeout_ms":500},"secrets":names})
}
fn document(node: Value) -> Value {
    json!({"acpflow_version":"1","flow":{"id":"independent-binding","contract_version":"1"},"runtimes":{"unused":{"command":"independent-must-not-spawn"}},"nodes":[node],"edges":[{"id":"begin","from":"start","to":"c"},{"id":"done","from":"c","to":"end"}]})
}
fn load(root: &Path, doc: &Value) -> LoadedDefinition {
    let file = root.join("flow.json");
    std::fs::write(&file, doc.to_string()).unwrap();
    LoadedDefinition::load(&file).unwrap()
}
struct Case {
    dir: tempfile::TempDir,
    db: PathBuf,
    key: PathBuf,
    revision: String,
}
impl Case {
    fn new() -> Self {
        let dir = sandbox();
        let db = dir.path().join("state.db");
        let key = dir.path().join("private").join("keyring.bin");
        drop(Store::open(&db).unwrap());
        let vault = Vault::new(&db, &key).unwrap();
        vault.initialize(PASSWORD).unwrap();
        let reference = vault.register("DEMO_TOKEN", VALUE, PASSWORD).unwrap();
        Self {
            dir,
            db,
            key,
            revision: reference.revision,
        }
    }
    fn vault(&self) -> Vault {
        Vault::new(&self.db, &self.key).unwrap()
    }
}
struct Fixed(String);
impl SecretProvider for Fixed {
    fn version(&self, _: &str) -> CodeResult<String> {
        Ok(self.0.clone())
    }
    fn resolve(&self, _: &str, _: &str) -> CodeResult<String> {
        Ok(VALUE.into())
    }
}
#[test]
fn independent_loop_occurrence_cannot_hide_a_legacy_source_snapshot() {
    let c = Case::new();
    let mut doc = document(code("c", &["DEMO_TOKEN"]));
    doc["loop_region"] = json!({"id":"rounds","body":["nodes.c"],"max_iterations":2,"exit_gate":"nodes.c.output.structured.pass == true","on_exhausted":"exhausted"});
    doc["edges"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"exhausted","from":"c","to":"end"}));
    let definition = load(c.dir.path(), &doc);
    let mut store = Store::open(&c.db).unwrap();
    store
        .create_flow("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    let node = store.nodes("flow").unwrap().remove(0);
    assert_eq!(node.iteration, Some(1));
    let physical: String = Connection::open(&c.db)
        .unwrap()
        .query_row(
            "SELECT node_id FROM node_instances WHERE id=?1",
            [&node.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(physical.starts_with("@loop/"));
    let Node::Code(code) = &definition.definition.nodes[0] else {
        panic!()
    };
    let frozen = FrozenInputs::prepare(code, json!({}), c.dir.path(), &Fixed(c.revision));
    assert!(frozen.vault_uuid.is_none());
    store
        .start_node(&node.id, &event::encode(&frozen).unwrap())
        .unwrap();
    let recovered = recovery::scan(&store);
    assert!(
        matches!(recovered, Err(Error::Corrupt)),
        "loop source mismatch accepted: {recovered:?}"
    );
}
#[test]
fn independent_no_binding_flow_rejects_forged_binding_and_pin_projections() {
    let c = Case::new();
    let doc = document(agent("c"));
    let definition = load(c.dir.path(), &doc);
    let mut store = Store::open(&c.db).unwrap();
    store
        .create_flow("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    assert!(
        store
            .flow("flow")
            .unwrap()
            .definition
            .secret_bindings
            .is_none()
    );
    let id = c.vault().metadata().unwrap().unwrap().vault_uuid;
    let db = Connection::open(&c.db).unwrap();
    db.execute(
        "INSERT INTO secret_bindings VALUES('flow','c','DEMO_TOKEN',?1,?2)",
        params![id, c.revision],
    )
    .unwrap();
    db.execute("INSERT INTO secret_pins VALUES('flow',?1,0)", [&c.revision])
        .unwrap();
    let recovered = recovery::scan(&store);
    assert!(
        matches!(recovered, Err(Error::Corrupt)),
        "unbacked SQL projection accepted: {recovered:?}"
    );
}
#[tokio::test]
async fn independent_resumed_vault_code_default_guard_uses_frozen_vault_source() {
    let c = Case::new();
    let mut node = code("c", &["DEMO_TOKEN"]);
    node["on_failure"] = json!({"default_output":{"structured":{"ok":true}}});
    let definition = load(c.dir.path(), &document(node));
    let unlocked = Arc::new(c.vault().unlock(PASSWORD).unwrap());
    let failures = Arc::new(AtomicUsize::new(0));
    let observed = failures.clone();
    let engine = Engine::new(
        Store::open(&c.db).unwrap(),
        Arc::new(move |event| {
            if event.kind == "NodeFailed" {
                observed.fetch_add(1, Ordering::SeqCst);
                return Err(Error::Storage);
            }
            Ok(())
        }),
    )
    .with_vault(unlocked.clone())
    .unwrap()
    .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    let _ = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    let store = Store::open(&c.db).unwrap();
    let node = store.nodes("flow").unwrap().remove(0);
    assert_eq!(node.status, NodeStatus::Failed);
    let input: FrozenInputs = event::decode(node.input_snapshot.as_deref().unwrap()).unwrap();
    assert!(input.vault_uuid.is_some());
    assert!(input.preparation_error.is_none());
    assert!(store.failure_resolution(&node.id).unwrap().is_none());
    drop(store);
    let engine = Engine::new(Store::open(&c.db).unwrap(), Arc::new(|_| Ok(())))
        .with_vault(unlocked)
        .unwrap()
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    let outcome = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(
        outcome.unwrap().status,
        FlowStatus::Succeeded,
        "frozen Vault source was sent to legacy provider during failure recovery"
    );
}
fn seed_old_frozen(c: &Case, definition: &LoadedDefinition) {
    let frozen = definition.freeze();
    assert!(frozen.secret_bindings.is_none());
    assert!(frozen.engine_semantics.is_some());
    let raw = event::encode(&frozen).unwrap();
    let input = "{}";
    let workspace = c.dir.path().to_str().unwrap();
    let start = NewEvent {
        event_id: "flow:start".into(),
        flow_instance_id: "flow".into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: json!({"def_version":definition.def_version,"input_hash":event::digest(input.as_bytes()),"snapshot_hash":event::digest(raw.as_bytes()),"entry":"c","workspace_hash":event::digest(workspace.as_bytes())}),
    };
    let mut event = Event {
        seq: 1,
        event_id: start.event_id.clone(),
        flow_instance_id: "flow".into(),
        node_instance_id: None,
        kind: "Start".into(),
        payload: start.payload.clone(),
        prev_hash: event::GENESIS.into(),
        hash: String::new(),
        content_hash: start.content_hash().unwrap(),
        ts: "1700000000.001Z".into(),
    };
    event.hash = event.calculate_hash().unwrap();
    let db = Connection::open(&c.db).unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute("INSERT INTO flow_instances(id,def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at,updated_at,last_event_seq,last_event_hash)VALUES('flow',?1,?2,'1',?3,?4,?5,'running',?8,?6,?6,1,?7)",params![definition.definition.flow.id,definition.def_version,raw,input,workspace,event.ts,event.hash,event::encode(&vec!["flow:c"]).unwrap()]).unwrap();
    db.execute("INSERT INTO event_log(seq,event_id,prev_hash,hash,content_hash,ts,flow_instance_id,node_instance_id,kind,payload)VALUES(1,?1,?2,?3,?4,?5,'flow',NULL,'Start',?6)",params![event.event_id,event.prev_hash,event.hash,event.content_hash,event.ts,event::encode(&event.payload).unwrap()]).unwrap();
    db.execute(
        "INSERT INTO outbox(consumer_id,event_id,seq)VALUES('local','flow:start',1)",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO node_instances(id,flow_instance_id,node_id,attempt,status,last_event_seq)VALUES('flow:c','flow','c',1,'pending',1)",[]).unwrap();
}
struct Partial {
    a: AtomicUsize,
    b: AtomicUsize,
}
impl SecretProvider for Partial {
    fn version(&self, _: &str) -> CodeResult<String> {
        Ok("legacy-version-unchanged".into())
    }
    fn resolve(&self, name: &str, version: &str) -> CodeResult<String> {
        assert_eq!(version, "legacy-version-unchanged");
        if name == "A_KEY" {
            self.a.fetch_add(1, Ordering::SeqCst);
            Ok(VALUE.into())
        } else {
            assert_eq!(name, "B_KEY");
            self.b.fetch_add(1, Ordering::SeqCst);
            Err(CodeError::ProviderMissing)
        }
    }
}
#[tokio::test]
async fn independent_partial_legacy_values_do_not_skip_complete_default_guard() {
    let c = Case::new();
    let mut node = code("c", &["A_KEY", "B_KEY"]);
    node["on_failure"] = json!({"default_output":{"structured":{"ok":true}}});
    let definition = load(c.dir.path(), &document(node));
    seed_old_frozen(&c, &definition);
    let provider = Arc::new(Partial {
        a: AtomicUsize::new(0),
        b: AtomicUsize::new(0),
    });
    let Node::Code(code) = &definition.definition.nodes[0] else {
        panic!()
    };
    let frozen = FrozenInputs::prepare(code, json!({}), c.dir.path(), provider.as_ref());
    let mut store = Store::open(&c.db).unwrap();
    store
        .start_node("flow:c", &event::encode(&frozen).unwrap())
        .unwrap();
    assert!(recovery::scan(&store).is_ok());
    drop(store);
    let engine = Engine::new(Store::open(&c.db).unwrap(), Arc::new(|_| Ok(())))
        .with_secret_provider(provider.clone())
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    let result = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(
        result.unwrap().status,
        FlowStatus::Failed,
        "partial remembered values incorrectly authorized default_output"
    );
    assert_eq!(provider.a.load(Ordering::SeqCst), 2);
    assert_eq!(provider.b.load(Ordering::SeqCst), 2);
}

fn binding_agent(id: &str, name: &str) -> Value {
    let mut a = agent(id);
    a["secrets"] = json!([name]);
    a
}
fn allow(doc: &mut Value, names: &[&str]) {
    doc["runtimes"]["unused"]["command"] = json!(std::env::current_exe().unwrap());
    doc["runtimes"]["unused"]["args"] = json!(["--list"]);
    doc["runtimes"]["unused"]["secret_env_allowlist"] = json!(names);
}
fn rows(db: &Path) -> std::collections::BTreeMap<String, Vec<Vec<rusqlite::types::Value>>> {
    let c = Connection::open(db).unwrap();
    let names=c.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    names
        .into_iter()
        .map(|name| {
            assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
            let mut q = c
                .prepare(&format!("SELECT * FROM {name} ORDER BY rowid"))
                .unwrap();
            let n = q.column_count();
            let rows = q
                .query_map([], |r| {
                    (0..n)
                        .map(|i| r.get(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}
fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
#[cfg(not(target_os = "macos"))]
fn broad_graph() -> Value {
    let mut fan = binding_agent("fan", "DEMO_TOKEN");
    fan["fan_out"] = json!({"items":"flow.input.items","max_items":2,"concurrency":1,"failure_policy":"collect"});
    let mut doc = document(code("c", &["DEMO_TOKEN"]));
    doc["nodes"] = json!([code("c",&["DEMO_TOKEN"]),{"id":"gate","type":"gate","input":{"source":"nodes.c.output"},"default_edge":"skip"},binding_agent("optional","OPTIONAL_TOKEN"),code("tail",&["DEMO_TOKEN"]),fan]);
    allow(&mut doc, &["DEMO_TOKEN", "OPTIONAL_TOKEN"]);
    doc["loop_region"] = json!({"id":"rounds","body":["nodes.c","nodes.gate","nodes.optional","nodes.tail"],"max_iterations":2,"exit_gate":"nodes.tail.output.structured.pass == true","on_exhausted":"exhausted"});
    doc["edges"] = json!([{"id":"begin","from":"start","to":"c"},{"id":"check","from":"c","to":"gate"},{"id":"take","from":"gate","to":"optional","when":"nodes.c.output.structured.choose == true"},{"id":"skip","from":"gate","to":"tail"},{"id":"join","from":"optional","to":"tail"},{"id":"leave","from":"tail","to":"fan"},{"id":"exhausted","from":"tail","to":"fan"},{"id":"done","from":"fan","to":"end"}]);
    doc
}
#[test]
#[cfg(not(target_os = "macos"))]
fn independent_all_flat_roles_freeze_without_key_access_and_pins_are_deduplicated() {
    let c = Case::new();
    let other = c
        .vault()
        .register(
            "OPTIONAL_TOKEN",
            "public synthetic optional value",
            PASSWORD,
        )
        .unwrap();
    let definition = load(c.dir.path(), &broad_graph());
    let id = c.vault().metadata().unwrap().unwrap().vault_uuid;
    std::fs::remove_file(&c.key).unwrap();
    let held = acpflow::vault::operation::acquire_vault(&id).unwrap();
    let mut store = Store::open(&c.db).unwrap();
    store
        .create_flow("flow", &definition, &json!({"items":[1]}), c.dir.path())
        .unwrap();
    drop(held);
    let flow = store.flow("flow").unwrap();
    let b = flow.definition.secret_bindings.as_ref().unwrap();
    assert_eq!(b.version, 1);
    assert_eq!(b.vault_uuid, id);
    assert_eq!(
        b.nodes.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["c", "fan", "optional", "tail"]
    );
    assert_eq!(b.nodes["optional"]["OPTIONAL_TOKEN"], other.revision);
    for node in ["c", "fan", "tail"] {
        assert_eq!(b.nodes[node]["DEMO_TOKEN"], c.revision);
    }
    assert_eq!(store.nodes("flow").unwrap().len(), 1);
    let db = Connection::open(&c.db).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM secret_bindings WHERE flow_instance_id='flow'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        4
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM secret_pins WHERE flow_instance_id='flow' AND released=0",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    let raw: String = db
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id='flow'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let events = store.events(Some("flow")).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind, "Start");
    assert_eq!(events[1].kind, "SecretBindingsFrozen");
    assert_eq!(events[0].payload["snapshot_hash"], sha(raw.as_bytes()));
    assert_eq!(events[1].payload["snapshot_hash"], sha(raw.as_bytes()));
    let binding_raw = format!(
        r#"{{"version":1,"vault_uuid":{},"nodes":{}}}"#,
        serde_json::to_string(&b.vault_uuid).unwrap(),
        serde_json::to_string(&b.nodes).unwrap()
    );
    assert_eq!(
        events[1].payload["bindings_hash"],
        sha(binding_raw.as_bytes())
    );
    assert!(recovery::scan(&store).is_ok());
    assert!(!raw.contains(VALUE));
}
#[cfg(feature = "test-hooks")]
#[test]
fn independent_create_binding_batch_rolls_back_at_each_projection_boundary() {
    let c = Case::new();
    let definition = load(c.dir.path(), &document(code("c", &["DEMO_TOKEN"])));
    for table in ["secret_bindings", "secret_pins", "node_instances"] {
        let mut store = Store::open(&c.db).unwrap();
        let before = rows(&c.db);
        let table = table.to_owned();
        store.before_projection(move|tx|{tx.execute_batch(&format!("CREATE TEMP TRIGGER independent_binding_abort BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'independent'); END;")).unwrap();});
        assert!(matches!(
            store.create_flow("flow", &definition, &json!({}), c.dir.path()),
            Err(Error::Storage)
        ));
        assert_eq!(rows(&c.db), before);
        assert!(store.events(Some("flow")).unwrap().is_empty());
    }
}
#[test]
fn independent_repeat_create_keeps_old_refs_and_new_flow_gets_latest() {
    let c = Case::new();
    let definition = load(c.dir.path(), &document(code("c", &["DEMO_TOKEN"])));
    let mut store = Store::open(&c.db).unwrap();
    store
        .create_flow("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    let old = rows(&c.db);
    let newest = c
        .vault()
        .register(
            "DEMO_TOKEN",
            "public synthetic newer binding value",
            PASSWORD,
        )
        .unwrap();
    let before = rows(&c.db);
    assert!(
        !store
            .create_flow("flow", &definition, &json!({}), c.dir.path())
            .unwrap()
            .inserted
    );
    assert_eq!(rows(&c.db), before);
    assert_eq!(
        store
            .flow("flow")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes["c"]["DEMO_TOKEN"],
        c.revision
    );
    assert!(matches!(
        store.create_flow("flow", &definition, &json!({"changed":true}), c.dir.path()),
        Err(Error::Conflict)
    ));
    store
        .create_flow("fresh", &definition, &json!({}), c.dir.path())
        .unwrap();
    assert_eq!(
        store
            .flow("fresh")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes["c"]["DEMO_TOKEN"],
        newest.revision
    );
    assert_eq!(
        rows(&c.db)["event_log"][..old["event_log"].len()],
        old["event_log"]
    );
    drop(store);
    assert!(recovery::scan(&Store::open(&c.db).unwrap()).is_ok());
}
#[test]
fn independent_missing_name_and_binding_projection_tampering_are_rejected() {
    let c = Case::new();
    let missing = load(c.dir.path(), &document(code("c", &["MISSING_NAME"])));
    let mut store = Store::open(&c.db).unwrap();
    let before = rows(&c.db);
    assert!(matches!(
        store.create_flow("flow", &missing, &json!({}), c.dir.path()),
        Err(Error::Definition(_))
    ));
    assert_eq!(rows(&c.db), before);
    let definition = load(c.dir.path(), &document(code("c", &["DEMO_TOKEN"])));
    store
        .create_flow("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    let original = rows(&c.db);
    Connection::open(&c.db)
        .unwrap()
        .execute(
            "UPDATE secret_pins SET released=1 WHERE flow_instance_id='flow'",
            [],
        )
        .unwrap();
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    Connection::open(&c.db)
        .unwrap()
        .execute(
            "UPDATE secret_pins SET released=0 WHERE flow_instance_id='flow'",
            [],
        )
        .unwrap();
    assert_eq!(rows(&c.db), original);
    Connection::open(&c.db)
        .unwrap()
        .execute(
            "DELETE FROM secret_bindings WHERE flow_instance_id='flow'",
            [],
        )
        .unwrap();
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
}
#[cfg(not(target_os = "macos"))]
#[tokio::test]
#[cfg_attr(
    target_os = "linux",
    ignore = "capability test: requires explicitly delegated ACPFLOW_TEST_AGENT_CGROUP_ROOT; run by native batch"
)]
async fn independent_late_fanout_children_inherit_frozen_parent_not_latest() {
    let c = Case::new();
    let mut a = binding_agent("c", "DEMO_TOKEN");
    a["input"]["template"] = json!("{{index}}:{{item}}");
    a["fan_out"] = json!({"items":"flow.input.items","max_items":2,"concurrency":1,"failure_policy":"collect"});
    let mut doc = document(a);
    allow(&mut doc, &["DEMO_TOKEN"]);
    let definition = load(c.dir.path(), &doc);
    let stopped = Arc::new(AtomicUsize::new(0));
    let observed = stopped.clone();
    let engine = Engine::new(
        Store::open(&c.db).unwrap(),
        Arc::new(move |e| {
            if e.kind == "NodeStart" && e.node_instance_id.as_deref() == Some("flow:c") {
                observed.fetch_add(1, Ordering::SeqCst);
                return Err(Error::Storage);
            }
            Ok(())
        }),
    );
    let engine = configured_native_binding_engine(engine);
    engine
        .create(
            "flow",
            &definition,
            &json!({"items":["one","two"]}),
            c.dir.path(),
        )
        .unwrap();
    let _ = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
    assert!(
        Store::open(&c.db)
            .unwrap()
            .fan_out_children("flow:c", 1)
            .unwrap()
            .is_empty()
    );
    let newest = c
        .vault()
        .register("DEMO_TOKEN", "public synthetic child newer value", PASSWORD)
        .unwrap();
    assert_ne!(newest.revision, c.revision);
    let engine = configured_native_binding_engine(Engine::new(
        Store::open(&c.db).unwrap(),
        Arc::new(|_| Ok(())),
    ));
    let result = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(result.unwrap().status, FlowStatus::Succeeded);
    let store = Store::open(&c.db).unwrap();
    let children = store.fan_out_children("flow:c", 1).unwrap();
    assert_eq!(children.len(), 2);
    for child in children {
        let flow = store.flow(&child).unwrap();
        assert_eq!(
            flow.definition.secret_bindings.unwrap().nodes["c"]["DEMO_TOKEN"],
            c.revision
        );
        let events = store.events(Some(&child)).unwrap();
        assert_eq!(events[0].kind, "Start");
        assert_eq!(events[1].kind, "SecretBindingsFrozen");
        assert!(!events.iter().any(|e| e.kind == "process_spawned"));
    }
    assert!(recovery::scan(&store).is_ok());
}
#[cfg(not(target_os = "macos"))]
#[tokio::test]
#[cfg_attr(
    target_os = "linux",
    ignore = "capability test: requires explicitly delegated ACPFLOW_TEST_AGENT_CGROUP_ROOT; run by native batch"
)]
async fn independent_loop_round_two_preserves_first_binding_after_registration() {
    let c = Case::new();
    let mut a = binding_agent("c", "DEMO_TOKEN");
    a["on_failure"] = json!({"default_output":{"structured":{"pass":false}}});
    let mut doc = document(a);
    allow(&mut doc, &["DEMO_TOKEN"]);
    doc["loop_region"] = json!({"id":"rounds","body":["nodes.c"],"max_iterations":2,"exit_gate":"nodes.c.output.structured.pass == true","on_exhausted":"exhausted"});
    doc["edges"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"exhausted","from":"c","to":"end"}));
    let definition = load(c.dir.path(), &doc);
    let stopped = Arc::new(AtomicUsize::new(0));
    let flag = stopped.clone();
    let engine = Engine::new(
        Store::open(&c.db).unwrap(),
        Arc::new(move |e| {
            if e.kind == "LoopNextIteration" {
                flag.fetch_add(1, Ordering::SeqCst);
                return Err(Error::Storage);
            }
            Ok(())
        }),
    );
    let engine = configured_native_binding_engine(engine);
    engine
        .create("flow", &definition, &json!({}), c.dir.path())
        .unwrap();
    let _ = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
    c.vault()
        .register("DEMO_TOKEN", "public synthetic loop newer value", PASSWORD)
        .unwrap();
    let engine = configured_native_binding_engine(Engine::new(
        Store::open(&c.db).unwrap(),
        Arc::new(|_| Ok(())),
    ));
    let result = engine.drive("flow").await;
    engine.shutdown().await;
    assert_eq!(result.unwrap().status, FlowStatus::Succeeded);
    let store = Store::open(&c.db).unwrap();
    let nodes = store.nodes("flow").unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(nodes.iter().all(|n| n.status == NodeStatus::Failed));
    assert_eq!(
        store
            .flow("flow")
            .unwrap()
            .definition
            .secret_bindings
            .unwrap()
            .nodes["c"]["DEMO_TOKEN"],
        c.revision
    );
    assert!(
        !store
            .events(Some("flow"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "process_spawned")
    );
    assert!(recovery::scan(&store).is_ok());
}
#[test]
fn independent_agent_parser_rejects_control_names_without_tightening_code_names() {
    let dir = sandbox();
    for name in [
        "PATH",
        "SystemRoot",
        "SYSTEMROOT",
        "COMSPEC",
        "HOME",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "LD_PRELOAD",
        "DYLD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONHOME",
        "GIT_CONFIG",
        "SSH_AUTH_SOCK",
        "WINDIR",
        "PATHEXT",
        "LOCALAPPDATA",
        "BASH_ENV",
        "DOTNET_STARTUP_HOOKS",
        "COMPLUS_Version",
        "lowercase",
        "1BAD",
        "BAD-NAME",
    ] {
        let mut doc = document(binding_agent("c", name));
        allow(&mut doc, &[name]);
        std::fs::write(dir.path().join("bad.json"), doc.to_string()).unwrap();
        assert!(
            LoadedDefinition::load(&dir.path().join("bad.json")).is_err(),
            "accepted unsafe Agent name {name}"
        );
    }
    for whitelist in [
        json!([]),
        json!(["OTHER"]),
        json!(["DEMO_TOKEN", "DEMO_TOKEN"]),
        json!(["DEMO_TOKEN", "demo_token"]),
    ] {
        let mut doc = document(binding_agent("c", "DEMO_TOKEN"));
        doc["runtimes"]["unused"]["secret_env_allowlist"] = whitelist;
        std::fs::write(dir.path().join("bad.json"), doc.to_string()).unwrap();
        assert!(LoadedDefinition::load(&dir.path().join("bad.json")).is_err());
    }
    let mut duplicate = document(binding_agent("c", "DEMO_TOKEN"));
    allow(&mut duplicate, &["DEMO_TOKEN"]);
    duplicate["nodes"][0]["secrets"] = json!(["DEMO_TOKEN", "DEMO_TOKEN"]);
    std::fs::write(dir.path().join("bad.json"), duplicate.to_string()).unwrap();
    assert!(LoadedDefinition::load(&dir.path().join("bad.json")).is_err());
    let code_doc = document(code("c", &["PATH", "lowercase", "1NAME", "GIT_CONFIG"]));
    load(dir.path(), &code_doc);
}
#[test]
fn independent_plain_frozen_runtime_serialization_keeps_legacy_bytes_and_ignores_locked_vault() {
    #[derive(serde::Serialize)]
    struct OldRuntime<'a> {
        command: &'a str,
        args: &'a [String],
        idle_ttl: &'a str,
    }
    let c = Case::new();
    let definition = load(c.dir.path(), &document(agent("c")));
    let runtime = &definition.runtimes["unused"];
    let old = OldRuntime {
        command: &runtime.command,
        args: &runtime.args,
        idle_ttl: &runtime.idle_ttl,
    };
    assert_eq!(
        serde_json::to_vec(runtime).unwrap(),
        serde_json::to_vec(&old).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&(
            runtime,
            c.dir.path(),
            Vec::<String>::new(),
            acpflow::definition::Permission::Inherit
        ))
        .unwrap(),
        serde_json::to_vec(&(
            old,
            c.dir.path(),
            Vec::<String>::new(),
            acpflow::definition::Permission::Inherit
        ))
        .unwrap()
    );
    assert!(
        serde_json::to_value(&definition.definition.nodes[0])
            .unwrap()
            .get("secrets")
            .is_none()
    );
    std::fs::remove_file(&c.key).unwrap();
    Connection::open(&c.db)
        .unwrap()
        .execute("UPDATE vault_meta SET generation=99", [])
        .unwrap();
    let mut store = Store::open(&c.db).unwrap();
    store
        .create_flow("ordinary", &definition, &json!({}), c.dir.path())
        .unwrap();
    assert!(
        store
            .flow("ordinary")
            .unwrap()
            .definition
            .secret_bindings
            .is_none()
    );
    assert!(recovery::scan(&store).is_ok());
}

fn complete_plain_agent(store: &mut Store, id: &str) {
    let node = store.node(id).unwrap();
    store.start_node(id, "constant").unwrap();
    let output:acpflow::envelope::Envelope=serde_json::from_value(json!({"envelope_version":"1","node_id":node.node_id,"attempt":1,"reattempted":false,"text":"","stop_reason":"end_turn","structured":{"take":false},"structured_provenance":null,"artifacts":[],"usage":{"input_tokens":null,"output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null},"events_ref":"eventlog://independent","started_at":"start","finished_at":"finish"})).unwrap();
    store.complete_node(id, &output).unwrap();
}
#[tokio::test]
async fn independent_preparation_failures_keep_vault_source_without_unlocking() {
    for missing_input in [false, true] {
        let c = Case::new();
        let mut node = code("c", &["DEMO_TOKEN"]);
        node["on_failure"] = json!({"default_output":{"structured":{"safe":true}}});
        let mut doc = document(node);
        if missing_input {
            doc["nodes"][0]["input"]["source"] = json!("nodes.producer.output");
            doc["nodes"].as_array_mut().unwrap().extend([agent("a"),json!({"id":"gate","type":"gate","input":{"source":"nodes.a.output"},"default_edge":"skip"}),code("producer",&[])]);
            doc["edges"] = json!([{"id":"begin","from":"start","to":"a"},{"id":"to_gate","from":"a","to":"gate"},{"id":"take","from":"gate","to":"producer","when":"nodes.a.output.structured.take == true"},{"id":"skip","from":"gate","to":"c"},{"id":"produce","from":"producer","to":"c"},{"id":"done","from":"c","to":"end"}]);
        } else {
            doc["nodes"][0]["artifacts"] = json!({"DATA":{"path":"missing-artifact.txt"}});
        }
        let definition = load(c.dir.path(), &doc);
        let mut store = Store::open(&c.db).unwrap();
        store
            .create_flow("flow", &definition, &json!({}), c.dir.path())
            .unwrap();
        if missing_input {
            complete_plain_agent(&mut store, "flow:a");
            store
                .advance("flow:a", "gate", json!({"edge":"to_gate"}))
                .unwrap();
        }
        std::fs::remove_file(&c.key).unwrap();
        let engine = Engine::new(store, Arc::new(|_| Ok(())))
            .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
        let result = engine.drive("flow").await;
        engine.shutdown().await;
        assert_eq!(result.unwrap().status, FlowStatus::Succeeded);
        let store = Store::open(&c.db).unwrap();
        let node = store.node("flow:c").unwrap();
        let frozen: FrozenInputs = event::decode(node.input_snapshot.as_deref().unwrap()).unwrap();
        assert!(frozen.vault_uuid.is_some());
        assert!(frozen.secret_refs.is_empty());
        assert!(frozen.preparation_error.is_some());
        if missing_input {
            assert_eq!(frozen.preparation_error, Some(CodeError::InputMissing));
        }
        assert!(
            !store
                .events(Some("flow"))
                .unwrap()
                .iter()
                .any(|e| e.kind == "CodeEpisodeStarted" || e.kind == "process_spawned")
        );
        assert!(recovery::scan(&store).is_ok());
    }
}
#[tokio::test]
async fn independent_vault_control_failures_never_become_code_default_output() {
    for mode in ["busy", "storage", "corrupt"] {
        let c = Case::new();
        let mut node = code("c", &["DEMO_TOKEN"]);
        node["on_failure"] = json!({"default_output":{"structured":{"safe":true}}});
        let definition = load(c.dir.path(), &document(node));
        let unlocked = Arc::new(c.vault().unlock(PASSWORD).unwrap());
        let other = c.dir.path().join("other.db");
        let mismatched = Engine::new(Store::open(&other).unwrap(), Arc::new(|_| Ok(())))
            .with_vault(unlocked.clone());
        assert!(matches!(mismatched, Err(Error::Conflict)));
        let engine = Engine::new(Store::open(&c.db).unwrap(), Arc::new(|_| Ok(())))
            .with_vault(unlocked)
            .unwrap()
            .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
        engine
            .create("flow", &definition, &json!({}), c.dir.path())
            .unwrap();
        let held = if mode == "busy" {
            Some(
                acpflow::vault::operation::acquire_vault(
                    &c.vault().metadata().unwrap().unwrap().vault_uuid,
                )
                .unwrap(),
            )
        } else {
            None
        };
        if mode == "storage" {
            std::fs::hard_link(&c.key, c.key.with_extension("alias")).unwrap();
        }
        if mode == "corrupt" {
            use sha2::{Digest, Sha256};
            let mut hash = Sha256::new();
            hash.update(b"acpflow/vault/ciphertext/v1\0");
            hash.update([0u8; 24]);
            hash.update([0u8; 24]);
            let hash = format!("{:x}", hash.finalize());
            let db = Connection::open(&c.db).unwrap();
            db.execute("UPDATE vault_revisions SET nonce=zeroblob(24),ciphertext=zeroblob(24),ciphertext_hash=?1",[&hash]).unwrap();
            let(seq,previous,ts,kind,raw):(i64,String,String,String,String)=db.query_row("SELECT seq,prev_hash,ts,kind,payload FROM vault_audit WHERE kind='SecretRegistered'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
            let mut payload: Value = serde_json::from_str(&raw).unwrap();
            payload["ciphertext_hash"] = json!(hash);
            let encoded = serde_json::to_string(&json!([
                "acpflow/vault/audit/v1",
                seq,
                previous,
                ts,
                kind,
                payload
            ]))
            .unwrap();
            let audit_hash = sha(encoded.as_bytes());
            db.execute_batch("DROP TRIGGER vault_audit_immutable_update")
                .unwrap();
            db.execute(
                "UPDATE vault_audit SET payload=?1,hash=?2 WHERE seq=?3",
                params![payload.to_string(), audit_hash, seq],
            )
            .unwrap();
            assert!(c.vault().metadata().unwrap().is_some());
        }
        let result = engine.drive("flow").await;
        assert!(
            matches!(
                (mode, result),
                ("busy", Err(Error::Busy))
                    | ("storage", Err(Error::Storage))
                    | ("corrupt", Err(Error::Corrupt))
            ),
            "control error was converted into a business outcome in {mode}"
        );
        drop(held);
        engine.shutdown().await;
        let store = Store::open(&c.db).unwrap();
        assert_eq!(store.flow("flow").unwrap().status, FlowStatus::Running);
        assert!(
            !store
                .events(Some("flow"))
                .unwrap()
                .iter()
                .any(|e| e.kind == "NodeFailed"
                    || e.kind == "FailureResolved"
                    || e.kind == "CodeEpisodeStarted")
        );
    }
}
