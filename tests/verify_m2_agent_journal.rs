//! Independent launch journal acceptance; no implementation fixtures.
#![cfg(windows)]
use acpflow::{
    Error,
    agent_process::{Accepted, Authorization, Control, PROTOCOL, Ready, confirm_exit},
    definition::LoadedDefinition,
    event, recovery,
    store::Store,
    vault::{Vault, private_file::PrivateFile},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
const PASSWORD: &[u8] = b"independent-journal-password";
const SECRET: &str = "independent-journal-value";
struct Case {
    root: PathBuf,
    db: PathBuf,
    definition: LoadedDefinition,
}
impl Case {
    fn new() -> Self {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = tempfile::tempdir_in(dunce::simplified(&base))
            .unwrap()
            .keep();
        let db = root.join("state.db");
        drop(Store::open(&db).unwrap());
        let key = root.join("vault").join("key.bin");
        let vault = Vault::new(&db, &key).unwrap();
        vault.initialize(PASSWORD).unwrap();
        vault.register("DEMO_TOKEN", SECRET, PASSWORD).unwrap();
        let document = json!({"acpflow_version":"1","flow":{"id":"independent-journal","contract_version":"1"},"runtimes":{"native":{"command":std::env::current_exe().unwrap(),"args":["--exact","agent_execution_actor","--ignored","--nocapture"],"secret_env_allowlist":["DEMO_TOKEN"]}},"nodes":[{"id":"a","type":"agent","runtime":"native","input":{"template":"public input"},"secrets":["DEMO_TOKEN"],"output_contract":{"structured":"none"}}],"edges":[{"id":"begin","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]});
        let path = root.join("flow.json");
        std::fs::write(&path, document.to_string()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow("flow", &definition, &json!({}), &root)
            .unwrap();
        store.start_node("flow:a", "public input").unwrap();
        eprintln!("independent journal evidence: {}", root.display());
        Self {
            root,
            db,
            definition,
        }
    }
    fn credential(&self, name: &str) -> File {
        let directory = self.root.join(format!("guard-{name}"));
        PrivateFile::create_directory(&directory).unwrap();
        let path = directory.join("empty.bin");
        let cap = PrivateFile::new(&path).unwrap();
        let lock = cap.lock().unwrap();
        cap.write(&[], false, &lock).unwrap();
        drop(lock);
        OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .unwrap()
    }
}
struct Native {
    control: Control,
    accepted: Accepted,
    child: Child,
}
impl Native {
    fn start(c: &Case, store: &mut Store, name: &str) -> Self {
        Self::start_for(c, store, name, "flow:a")
    }
    fn start_for(c: &Case, store: &mut Store, name: &str, node: &str) -> Self {
        let nonce = uuid::Uuid::new_v4().to_string();
        let control = Control::new(&nonce).unwrap();
        let credential = c.credential(name);
        let origin = control.prepare(&credential).unwrap();
        store.start_agent_launch(node, &origin).unwrap();
        Self::spawn(control, &credential, &nonce)
    }
    fn spawn(mut control: Control, credential: &File, nonce: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_acpflow-agent-launcher"))
            .args([
                "--nonce",
                nonce,
                "--parent",
                &std::process::id().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(credential.try_clone().unwrap()))
            .creation_flags(0x08000000)
            .spawn()
            .unwrap();
        let accepted = match control.accept_verified(child.id(), credential) {
            Ok(a) => a,
            Err(e) => {
                let _ = control.revoke();
                let _ = child.kill();
                let _ = child.wait();
                panic!("native acceptance failed: {e:?}")
            }
        };
        Self {
            control,
            accepted,
            child,
        }
    }
    fn ready(&self) -> &Ready {
        self.accepted.ready()
    }
}

fn payload(c: &Case, store: &Store, flow: &str, native: &Native, marker: &Path) -> Authorization {
    let frozen = store.flow(flow).unwrap().definition;
    Authorization {
        protocol: PROTOCOL.into(),
        nonce: native.ready().nonce.clone(),
        runtime: c.definition.runtimes["native"].clone(),
        workspace: c.root.clone(),
        references: frozen.secret_bindings.unwrap().nodes["a"].clone(),
        values: BTreeMap::from([("DEMO_TOKEN".into(), marker.to_str().unwrap().into())]),
    }
}
fn sha(value: Value) -> String {
    use sha2::{Digest, Sha256};
    fn ordered(value: Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .collect::<BTreeMap<_, _>>()
                    .into_iter()
                    .map(|(k, v)| (k, ordered(v)))
                    .collect(),
            ),
            Value::Array(a) => Value::Array(a.into_iter().map(ordered).collect()),
            v => v,
        }
    }
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&ordered(value)).unwrap())
    )
}
fn independently_verify(store: &Store, db: &Path) {
    let events = store.events(None).unwrap();
    let mut previous = "0".repeat(64);
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e.seq, i as i64 + 1);
        assert_eq!(e.prev_hash, previous);
        let mut raw = serde_json::to_value(e).unwrap();
        raw.as_object_mut().unwrap().remove("hash");
        assert_eq!(sha(raw), e.hash);
        if e.kind.starts_with("AgentLaunch") {
            let mut original = e.payload.clone();
            original
                .as_object_mut()
                .unwrap()
                .remove("_engine_audit_only");
            assert_eq!(
                sha(json!([
                    e.event_id,
                    e.flow_instance_id,
                    e.node_instance_id,
                    e.kind,
                    original
                ])),
                e.content_hash
            );
            assert!(!e.payload.to_string().contains(SECRET));
        }
        previous = e.hash.clone();
    }
    let c = Connection::open(db).unwrap();
    let actual = c
        .prepare("SELECT seq,event_id FROM outbox WHERE consumer_id='local' ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        actual,
        events
            .iter()
            .map(|e| (e.seq, e.event_id.clone()))
            .collect::<Vec<_>>()
    );
}
fn rows(db: &Path) -> BTreeMap<String, Vec<Vec<rusqlite::types::Value>>> {
    let c = Connection::open(db).unwrap();
    let names=c.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut s = c
                .prepare(&format!("SELECT * FROM \"{name}\" ORDER BY rowid"))
                .unwrap();
            let cols = s.column_count();
            let values = s
                .query_map([], |r| {
                    (0..cols)
                        .map(|i| r.get(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, values)
        })
        .collect()
}
fn abort_outbox(db: &Path, on: bool) {
    Connection::open(db).unwrap().execute_batch(if on {"CREATE TRIGGER independent_abort BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'independent'); END;"} else {"DROP TRIGGER independent_abort"}).unwrap();
}
fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !condition() {
        assert!(Instant::now() < deadline, "deterministic barrier watchdog");
        std::thread::yield_now();
    }
}

#[test]
fn independent_fresh_once_permit_rejects_foreign_control_and_frozen_payload_changes() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let one = Native::start(&c, &mut store, "one");
    store.own_agent_launch("flow", &one.accepted).unwrap();
    store
        .create_flow("other", &c.definition, &json!({}), &c.root)
        .unwrap();
    store.start_node("other:a", "public input").unwrap();
    let mut two = Native::start_for(&c, &mut store, "two", "other:a");
    assert!(store.own_agent_launch("flow", &two.accepted).is_err());
    store.own_agent_launch("other", &two.accepted).unwrap();
    let first = store
        .authorize_agent_launch("flow", &one.ready().nonce)
        .unwrap()
        .unwrap();
    let marker_one = c.root.join("never-one.txt");
    let authorization_one = payload(&c, &store, "flow", &one, &marker_one);
    first.validate_payload(&authorization_one).unwrap();
    let mut bad = payload(&c, &store, "flow", &one, &marker_one);
    bad.runtime.args.push("not-frozen".into());
    assert!(matches!(first.validate_payload(&bad), Err(Error::Conflict)));
    assert!(matches!(
        two.control.authorize_committed(first, &authorization_one),
        Err(Error::Conflict)
    ));
    assert!(!marker_one.exists());
    let second = store
        .authorize_agent_launch("other", &two.ready().nonce)
        .unwrap()
        .unwrap();
    let marker = c.root.join("executed-two.txt");
    let authorization = payload(&c, &store, "other", &two, &marker);
    assert!(!marker.exists());
    two.control
        .authorize_committed(second, &authorization)
        .unwrap();
    until(|| marker.exists());
    assert_eq!(std::fs::read(&marker).unwrap(), b"executed-once");
    assert!(
        store
            .authorize_agent_launch("flow", &one.ready().nonce)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .authorize_agent_launch("other", &two.ready().nonce)
            .unwrap()
            .is_none()
    );
    independently_verify(&store, &c.db);
    assert!(recovery::scan(&store).is_ok());
    drop(store);
    let mut reopened = Store::open(&c.db).unwrap();
    assert!(
        reopened
            .authorize_agent_launch("other", &two.ready().nonce)
            .unwrap()
            .is_none()
    );
}

#[test]
fn independent_cancel_first_records_late_owner_without_permission_and_keeps_responsibility() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let native = Native::start(&c, &mut store, "cancel");
    store
        .terminate(
            "flow",
            acpflow::state::FlowStatus::Cancelled,
            "external_cancel",
        )
        .unwrap();
    store.own_agent_launch("flow", &native.accepted).unwrap();
    assert!(
        store
            .authorize_agent_launch("flow", &native.ready().nonce)
            .unwrap()
            .is_none()
    );
    let records = store.agent_launches("flow").unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].ready.is_some());
    assert!(!records[0].authorized);
    assert_eq!(records[0].birth_node_id, "flow:a");
    independently_verify(&store, &c.db);
    assert!(recovery::scan(&store).is_ok());
    let c2 = Case::new();
    let mut s = Store::open(&c2.db).unwrap();
    let native2 = Native::start(&c2, &mut s, "authorized-first");
    s.own_agent_launch("flow", &native2.accepted).unwrap();
    let permit = s
        .authorize_agent_launch("flow", &native2.ready().nonce)
        .unwrap()
        .unwrap();
    s.terminate(
        "flow",
        acpflow::state::FlowStatus::Cancelled,
        "external_cancel",
    )
    .unwrap();
    drop(permit);
    assert!(s.agent_launches("flow").unwrap()[0].authorized);
    assert!(
        s.authorize_agent_launch("flow", &native2.ready().nonce)
            .unwrap()
            .is_none()
    );
    assert!(recovery::scan(&s).is_ok());
}

#[test]
fn independent_all_journal_writes_roll_back_with_their_outbox() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let nonce = uuid::Uuid::new_v4().to_string();
    let control = Control::new(&nonce).unwrap();
    let guard = c.credential("rollback");
    let origin = control.prepare(&guard).unwrap();
    let before = rows(&c.db);
    abort_outbox(&c.db, true);
    assert!(matches!(
        store.start_agent_launch("flow:a", &origin),
        Err(Error::Storage)
    ));
    assert_eq!(rows(&c.db), before);
    abort_outbox(&c.db, false);
    store.start_agent_launch("flow:a", &origin).unwrap();
    store.start_agent_launch("flow:a", &origin).unwrap();
    let native = Native::spawn(control, &guard, &nonce);
    let before = rows(&c.db);
    abort_outbox(&c.db, true);
    assert!(matches!(
        store.own_agent_launch("flow", &native.accepted),
        Err(Error::Storage)
    ));
    assert_eq!(rows(&c.db), before);
    abort_outbox(&c.db, false);
    store.own_agent_launch("flow", &native.accepted).unwrap();
    let before = rows(&c.db);
    abort_outbox(&c.db, true);
    assert!(matches!(
        store.authorize_agent_launch("flow", &nonce),
        Err(Error::Storage)
    ));
    assert_eq!(rows(&c.db), before);
    abort_outbox(&c.db, false);
    assert!(!store.agent_launches("flow").unwrap()[0].authorized);
    let permit = store
        .authorize_agent_launch("flow", &nonce)
        .unwrap()
        .unwrap();
    drop(permit);
    assert!(
        store
            .authorize_agent_launch("flow", &nonce)
            .unwrap()
            .is_none()
    );
    independently_verify(&store, &c.db);
    assert!(!c.root.join("executed.txt").exists());
}

#[test]
fn independent_protocol_marker_loop_birth_and_old_business_field_remain_distinct() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    assert_eq!(
        store
            .flow("flow")
            .unwrap()
            .definition
            .agent_executor
            .as_deref(),
        Some(PROTOCOL)
    );
    let mut doc: Value =
        serde_json::from_slice(&std::fs::read(c.root.join("flow.json")).unwrap()).unwrap();
    doc["loop_region"] = json!({"id":"region","body":["nodes.a"],"max_iterations":1,"exit_gate":"nodes.a.output.structured.pass == true","on_exhausted":"done"});
    let file = c.root.join("loop.json");
    std::fs::write(&file, doc.to_string()).unwrap();
    let definition = LoadedDefinition::load(&file).unwrap();
    store
        .create_flow("loop", &definition, &json!({}), &c.root)
        .unwrap();
    let node = store.nodes("loop").unwrap().remove(0);
    assert_eq!(node.iteration, Some(1));
    store.start_node(&node.id, "public input").unwrap();
    let control = Control::new(&uuid::Uuid::new_v4().to_string()).unwrap();
    let guard = c.credential("loop");
    store
        .start_agent_launch(&node.id, &control.prepare(&guard).unwrap())
        .unwrap();
    assert_eq!(
        store.agent_launches("loop").unwrap()[0].birth_node_id,
        node.id
    );
    let protected_before = rows(&c.db);
    assert!(matches!(
        store.record(event::NewEvent {
            event_id: "independent-business-field".into(),
            flow_instance_id: "flow".into(),
            node_instance_id: Some("flow:a".into()),
            kind: "session_update".into(),
            payload: json!({"agent_control":{"password":"synthetic-password-should-be-redacted"}}),
        }),
        Err(acpflow::Error::Transition)
    ));
    assert_eq!(
        rows(&c.db),
        protected_before,
        "unprepared protected producer must write nothing"
    );
    assert_eq!(store.agent_launches("flow").unwrap().len(), 0);
    store.verify_chain().unwrap();
    let plain_file = c.root.join("plain.json");
    doc.as_object_mut().unwrap().remove("loop_region");
    doc["nodes"][0].as_object_mut().unwrap().remove("secrets");
    std::fs::write(&plain_file, doc.to_string()).unwrap();
    let plain = LoadedDefinition::load(&plain_file).unwrap();
    store
        .create_flow("plain", &plain, &json!({}), &c.root)
        .unwrap();
    let business = event::NewEvent {
        event_id: "independent-business-field".into(),
        flow_instance_id: "plain".into(),
        node_instance_id: Some("plain:a".into()),
        kind: "session_update".into(),
        payload: json!({"agent_control":{"password":"synthetic-password-should-be-redacted"}}),
    };
    store.record(business.clone()).unwrap();
    let event = store.events(Some("plain")).unwrap().pop().unwrap();
    assert!(
        !event
            .payload
            .to_string()
            .contains("synthetic-password-should-be-redacted")
    );
    assert_eq!(event.content_hash, business.content_hash().unwrap());
    assert!(event.payload.get("_engine_content_hash_scope").is_none());
    assert!(store.agent_launches("plain").unwrap().is_empty());
    store.verify_chain().unwrap();
    let raw: String = Connection::open(&c.db)
        .unwrap()
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id='plain'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        serde_json::from_str::<Value>(&raw)
            .unwrap()
            .get("agent_executor")
            .is_none()
    );
    let before = rows(&c.db);
    assert!(
        !store
            .create_flow("plain", &plain, &json!({}), &c.root)
            .unwrap()
            .inserted
    );
    assert_eq!(rows(&c.db), before);
    drop(store);
    let connection = Connection::open(&c.db).unwrap();
    let raw: String = connection
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id='flow'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut frozen: Value = serde_json::from_str(&raw).unwrap();
    frozen["agent_executor"] = json!("unknown-agent-protocol");
    connection
        .execute(
            "UPDATE flow_instances SET definition_snapshot=?1 WHERE id='flow'",
            [frozen.to_string()],
        )
        .unwrap();
    let before = rows(&c.db);
    assert!(matches!(
        Store::open(&c.db),
        Err(Error::Code(acpflow::code::CodeError::IncompatibleExecutor))
    ));
    assert_eq!(rows(&c.db), before);
}

fn reanchor(store: &Store, db: &Path) {
    let mut events = store.events(None).unwrap();
    let c = Connection::open(db).unwrap();
    c.execute_batch("DROP TRIGGER event_log_no_update; BEGIN IMMEDIATE")
        .unwrap();
    let mut previous = "0".repeat(64);
    for e in &mut events {
        e.prev_hash = previous;
        e.content_hash = sha(json!([
            e.event_id,
            e.flow_instance_id,
            e.node_instance_id,
            e.kind,
            e.payload
        ]));
        let mut value = serde_json::to_value(&*e).unwrap();
        value.as_object_mut().unwrap().remove("hash");
        e.hash = sha(value);
        previous = e.hash.clone();
        c.execute(
            "UPDATE event_log SET prev_hash=?2,hash=?3,content_hash=?4,payload=?5 WHERE seq=?1",
            params![
                e.seq,
                e.prev_hash,
                e.hash,
                e.content_hash,
                e.payload.to_string()
            ],
        )
        .unwrap();
    }
    for e in events.iter().rev() {
        c.execute(
            "UPDATE flow_instances SET last_event_hash=?2 WHERE id=?1 AND last_event_seq=?3",
            params![e.flow_instance_id, e.hash, e.seq],
        )
        .unwrap();
    }
    c.execute_batch("COMMIT; CREATE TRIGGER event_log_no_update BEFORE UPDATE ON event_log BEGIN SELECT RAISE(ABORT,'event log is append only'); END;").unwrap();
}
#[test]
fn independent_replay_rejects_semantic_birth_corruption_even_with_consistent_hashes() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let native = Native::start(&c, &mut store, "semantic");
    store.own_agent_launch("flow", &native.accepted).unwrap();
    drop(
        store
            .authorize_agent_launch("flow", &native.ready().nonce)
            .unwrap()
            .unwrap(),
    );
    drop(native);
    drop(store);
    for kind in [
        "birth_node",
        "birth_attempt",
        "ready_creation",
        "credential",
        "nonce",
        "outbox",
    ] {
        let path = c.root.join(format!("{kind}.db"));
        std::fs::copy(&c.db, &path).unwrap();
        let store = Store::open(&path).unwrap();
        if kind == "outbox" {
            Connection::open(&path)
                .unwrap()
                .execute(
                    "DELETE FROM outbox WHERE seq=(SELECT max(seq) FROM event_log)",
                    [],
                )
                .unwrap();
        } else {
            let event_kind = if kind.starts_with("birth") {
                "AgentLaunchStarted"
            } else if kind == "nonce" {
                "AgentLaunchAuthorized"
            } else {
                "AgentLaunchOwned"
            };
            let c = Connection::open(&path).unwrap();
            let (seq, raw): (i64, String) = c
                .query_row(
                    "SELECT seq,payload FROM event_log WHERE kind=?1",
                    [event_kind],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let mut value: Value = serde_json::from_str(&raw).unwrap();
            match kind {
                "birth_node" => {
                    value["agent_control"]["record"]["birth_node_id"] = json!("foreign:a")
                }
                "birth_attempt" => value["agent_control"]["record"]["birth_attempt"] = json!(0),
                "ready_creation" => {
                    value["agent_control"]["ready"]["creation"] = json!("windows:0")
                }
                "credential" => value["agent_control"]["ready"]["credential"]["index"] = json!(0),
                "nonce" => {
                    value["agent_control"]["nonce"] = json!(uuid::Uuid::new_v4().to_string())
                }
                _ => unreachable!(),
            }
            // Keep the append-only trigger installed for reanchor to remove once.
            c.execute_batch("DROP TRIGGER event_log_no_update").unwrap();
            c.execute(
                "UPDATE event_log SET payload=?2 WHERE seq=?1",
                params![seq, value.to_string()],
            )
            .unwrap();
            c.execute_batch("CREATE TRIGGER event_log_no_update BEFORE UPDATE ON event_log BEGIN SELECT RAISE(ABORT,'event log is append only'); END;").unwrap();
            drop(c);
            reanchor(&store, &path);
            independently_verify(&store, &path);
        }
        assert!(
            matches!(store.agent_launches("flow"), Err(Error::Corrupt)),
            "bad {kind} journal accepted"
        );
        assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_postcommit_actor_death_cannot_reissue_launch_permit() {
    let c = Case::new();
    let nonce = uuid::Uuid::new_v4().to_string();
    let marker = c.root.join("committed.marker");
    let release = c.root.join("never-release");
    let mut actor = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "journal_unknown_commit_actor",
            "--ignored",
            "--nocapture",
        ])
        .env("INDEPENDENT_JOURNAL_ROOT", &c.root)
        .env("INDEPENDENT_JOURNAL_NONCE", &nonce)
        .env(
            "ACPFLOW_TEST_PAUSE",
            format!("agent-launch-authorize-postcommit:{nonce}"),
        )
        .env("ACPFLOW_TEST_MARKER", &marker)
        .env("ACPFLOW_TEST_RELEASE", &release)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !marker.exists() {
        assert!(
            actor.try_wait().unwrap().is_none(),
            "actor exited before committed marker"
        );
        assert!(Instant::now() < deadline, "postcommit marker watchdog");
        std::thread::yield_now();
    }
    let ready: Ready =
        serde_json::from_slice(&std::fs::read(c.root.join("unknown-ready.json")).unwrap()).unwrap();
    let mut store = Store::open(&c.db).unwrap();
    assert!(store.agent_launches("flow").unwrap()[0].authorized);
    assert_eq!(
        store
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "AgentLaunchAuthorized")
            .count(),
        1
    );
    actor.kill().unwrap();
    actor.wait().unwrap();
    until(|| confirm_exit(&ready).unwrap());
    assert!(!c.root.join("unknown-executed.txt").exists());
    assert!(!c.root.join("unknown-permit-returned.txt").exists());
    assert!(
        store
            .authorize_agent_launch("flow", &nonce)
            .unwrap()
            .is_none()
    );
    independently_verify(&store, &c.db);
    assert!(recovery::scan(&store).is_ok());
}
#[cfg(feature = "test-hooks")]
#[test]
#[ignore = "private committed-window actor invoked by independent parent"]
fn journal_unknown_commit_actor() {
    let root = PathBuf::from(std::env::var_os("INDEPENDENT_JOURNAL_ROOT").unwrap());
    let db = root.join("state.db");
    let definition = LoadedDefinition::load(&root.join("flow.json")).unwrap();
    let c = Case {
        root,
        db,
        definition,
    };
    let nonce = std::env::var("INDEPENDENT_JOURNAL_NONCE").unwrap();
    let control = Control::new(&nonce).unwrap();
    let guard = c.credential("unknown");
    let mut store = Store::open(&c.db).unwrap();
    store
        .start_agent_launch("flow:a", &control.prepare(&guard).unwrap())
        .unwrap();
    let mut native = Native::spawn(control, &guard, &nonce);
    store.own_agent_launch("flow", &native.accepted).unwrap();
    std::fs::write(
        c.root.join("unknown-ready.json"),
        serde_json::to_vec(native.ready()).unwrap(),
    )
    .unwrap();
    let permit = store
        .authorize_agent_launch("flow", &nonce)
        .unwrap()
        .unwrap();
    std::fs::write(c.root.join("unknown-permit-returned.txt"), b"returned").unwrap();
    let marker = c.root.join("unknown-executed.txt");
    let authorization = payload(&c, &store, "flow", &native, &marker);
    native
        .control
        .authorize_committed(permit, &authorization)
        .unwrap();
    until(|| marker.exists());
}
impl Drop for Native {
    fn drop(&mut self) {
        let _ = self.control.revoke();
        let until = Instant::now() + Duration::from_secs(15);
        while self.child.try_wait().ok().flatten().is_none() && Instant::now() < until {
            std::thread::yield_now();
        }
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        assert!(
            confirm_exit(self.ready()).unwrap(),
            "native Job did not close"
        );
    }
}
fn corrupt_hash(db: &Path) {
    let connection = Connection::open(db).unwrap();
    connection
        .execute_batch("DROP TRIGGER event_log_no_update")
        .unwrap();
    assert_eq!(
        connection
            .execute(
                "UPDATE event_log SET hash=?1 WHERE kind='AgentLaunchStarted'",
                ["f".repeat(64)]
            )
            .unwrap(),
        1
    );
}
#[test]
fn independent_getter_rejects_broken_authoritative_chain() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let control = Control::new(&uuid::Uuid::new_v4().to_string()).unwrap();
    let guard = c.credential("getter");
    let origin = control.prepare(&guard).unwrap();
    store.start_agent_launch("flow:a", &origin).unwrap();
    corrupt_hash(&c.db);
    assert!(matches!(store.verify_chain(), Err(Error::Corrupt)));
    assert!(
        matches!(store.agent_launches("flow"), Err(Error::Corrupt)),
        "getter accepted invalid authority hash chain"
    );
}
#[test]
fn independent_authorization_rejects_broken_authoritative_chain() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let native = Native::start(&c, &mut store, "authorize");
    store.own_agent_launch("flow", &native.accepted).unwrap();
    corrupt_hash(&c.db);
    assert!(matches!(store.verify_chain(), Err(Error::Corrupt)));
    let result = store.authorize_agent_launch("flow", &native.ready().nonce);
    assert!(
        matches!(result, Err(Error::Corrupt)),
        "fresh launch permit was not rejected after authority corruption"
    );
}
#[test]
#[ignore = "private native actor; invoked by independent parent tests"]
fn agent_execution_actor() {
    let marker = std::env::var_os("DEMO_TOKEN").unwrap();
    std::fs::write(marker, b"executed-once").unwrap();
}

#[test]
fn independent_authorization_uses_historical_failure_not_forged_running_projection() {
    let c = Case::new();
    let mut store = Store::open(&c.db).unwrap();
    let native = Native::start(&c, &mut store, "historical");
    store.own_agent_launch("flow", &native.accepted).unwrap();
    store
        .fail_node(
            "flow:a",
            acpflow::state::ErrorClass::Permanent,
            "independent_failure",
        )
        .unwrap();
    Connection::open(&c.db)
        .unwrap()
        .execute(
            "UPDATE node_instances SET status='running' WHERE id='flow:a'",
            [],
        )
        .unwrap();
    assert!(matches!(recovery::scan(&store), Err(Error::Corrupt)));
    let result = store.authorize_agent_launch("flow", &native.ready().nonce);
    assert!(
        matches!(result, Err(Error::Corrupt)),
        "historically failed node received fresh launch authorization"
    );
}
