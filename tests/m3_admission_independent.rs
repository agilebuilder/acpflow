#![cfg(feature = "integration")]
//! Independently authored assertions from the approved integration contract.
use acpflow::{
    Error,
    definition::{LoadedDefinition, Node},
    integration::{
        facade::{Caller, Credential, Integration, StartReceipt},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
};
const WORKFLOW: &str = "independent-readonly";
const NOTE: &str = "private-business-sentinel-not-an-authority";
fn definition(root: &Path, label: &str) -> LoadedDefinition {
    let value = json!({"acpflow_version":"1","flow":{"id":"own-admission-proof","contract_version":"1","input_schema":{"type":"object","required":["job"],"properties":{"job":{"type":"integer","minimum":1},"note":{"type":"string"},"token":{"type":"string"}},"additionalProperties":false}},"runtimes":{"r":{"command":root.join("independent-runtime-never-created")}},"nodes":[{"id":"a","type":"agent","runtime":"r","input":{"template":label},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"a"},{"id":"e","from":"a","to":"end"}]});
    let path = root.join("independent-flow.yaml");
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    LoadedDefinition::load(&path).unwrap()
}
fn request(revision: &str, key: &str, input: Value) -> Request {
    Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":revision,"input":input,"idempotencyKey":key})).unwrap()).unwrap()
}
fn input() -> Value {
    json!({"job":7,"note":NOTE})
}
struct Fixture {
    db: PathBuf,
    api: Integration,
    principal: String,
    token: Credential,
    caller: Caller,
    revision: String,
    // Drop the SQLite/API handles before removing the owned temporary directory.
    root: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("own.db");
        let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
        let loaded = definition(root.path(), "original frozen prompt");
        let revision = api
            .register_workflow(WORKFLOW, &loaded, root.path())
            .unwrap();
        let (principal, token) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        let caller = api.authenticate(&principal, &token).unwrap();
        Self {
            root,
            db,
            api,
            principal,
            token,
            caller,
            revision,
        }
    }
    fn start(&mut self, key: &str) -> StartReceipt {
        self.api
            .start(&self.caller, &request(&self.revision, key, input()))
            .unwrap()
    }
}
fn count(db: &Path, table: &str) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}
fn bindings(db: &Path) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM event_log WHERE kind='IntegrationOperationBound'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn state(db: &Path) -> Vec<String> {
    let connection = Connection::open(db).unwrap();
    let mut result = vec![];
    for query in [
        "SELECT json_array(id,status,definition_snapshot,input,workspace,current_node_ids,last_event_seq,last_event_hash) FROM flow_instances ORDER BY id",
        "SELECT json_array(id,flow_instance_id,status,input_snapshot,output_envelope,last_event_seq) FROM node_instances ORDER BY id",
        "SELECT json_array(seq,event_id,prev_hash,hash,content_hash,payload) FROM event_log ORDER BY seq",
    ] {
        let mut statement = connection.prepare(query).unwrap();
        result.extend(
            statement
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
        );
    }
    result
}
fn node(flow: &str) -> String {
    format!("{flow}:a")
}
fn sql_fault(db: &Path, statement: &str) {
    let connection = Connection::open(db).unwrap();
    if statement == "DELETE FROM integration_scopes" {
        // Ordinary scope deletion is correctly FK-protected. This single
        // owner-fault case simulates lost metadata to test fail-closed reads.
        connection.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    }
    connection.execute_batch(statement).unwrap();
}

#[test]
fn independent_atomic_start_and_canonical_lost_reply_replay() {
    let mut f = Fixture::new();
    let first = f.start("principal-key");
    assert!(first.controller.is_some());
    assert_eq!(first.view.controller_epoch, 1);
    let before = state(&f.db);
    let reordered: Value =
        serde_json::from_str(&format!("{{\"note\":\"{NOTE}\",\"job\":7}}")).unwrap();
    let replay = f
        .api
        .start(&f.caller, &request(&f.revision, "principal-key", reordered))
        .unwrap();
    assert_eq!(replay.view.operation_id, first.view.operation_id);
    assert_eq!(replay.view.flow_id, first.view.flow_id);
    assert!(replay.controller.is_none());
    for table in [
        "integration_operations",
        "flow_instances",
        "integration_controllers",
    ] {
        assert_eq!(count(&f.db, table), 1);
    }
    assert_eq!(bindings(&f.db), 1);
    assert_eq!(before, state(&f.db));
    drop(first);
    let retry = f
        .api
        .start(&f.caller, &request(&f.revision, "principal-key", input()))
        .unwrap();
    assert!(retry.controller.is_none());
    assert_eq!(retry.view.flow_id, replay.view.flow_id);
}
#[test]
fn independent_invalid_input_and_unscoped_revision_create_nothing() {
    let mut f = Fixture::new();
    for bad in [
        json!({}),
        json!({"job":0}),
        json!({"job":"wrong"}),
        json!({"job":1,"runtime":"injected"}),
    ] {
        assert!(
            f.api
                .start(&f.caller, &request(&f.revision, "invalid", bad))
                .is_err()
        );
    }
    assert!(
        f.api
            .start(&f.caller, &request(&"b".repeat(64), "unknown", input()))
            .is_err()
    );
    let (p, t) = f.api.create_principal().unwrap();
    let caller = f.api.authenticate(&p, &t).unwrap();
    assert!(
        f.api
            .start(&caller, &request(&f.revision, "unscoped", input()))
            .is_err()
    );
    for table in [
        "integration_operations",
        "flow_instances",
        "integration_controllers",
        "event_log",
    ] {
        assert_eq!(count(&f.db, table), 0);
    }
}
#[test]
fn independent_conflicts_are_principal_scoped_not_session_scoped() {
    let mut f = Fixture::new();
    let first = f.start("caller-key");
    let error = f
        .api
        .start(
            &f.caller,
            &request(
                &f.revision,
                "caller-key",
                json!({"job":9,"note":"different"}),
            ),
        )
        .err()
        .unwrap();
    assert!(matches!(error, Error::Conflict));
    assert!(!error.to_string().contains(NOTE));
    let session = f.api.authenticate(&f.principal, &f.token).unwrap();
    let replay = f
        .api
        .start(&session, &request(&f.revision, "caller-key", input()))
        .unwrap();
    assert_eq!(replay.view.operation_id, first.view.operation_id);
    assert!(replay.controller.is_none());
    let (p, t) = f.api.create_principal().unwrap();
    f.api.allow_workflow(&p, WORKFLOW, &f.revision).unwrap();
    let caller = f.api.authenticate(&p, &t).unwrap();
    assert!(f.api.inspect(&caller, &first.view.operation_id).is_err());
    let other = f
        .api
        .start(&caller, &request(&f.revision, "caller-key", input()))
        .unwrap();
    assert_ne!(other.view.flow_id, first.view.flow_id);
    assert_eq!(count(&f.db, "integration_operations"), 2);
}
#[test]
fn independent_mid_transaction_abort_leaves_no_partial_admission() {
    let mut f = Fixture::new();
    sql_fault(
        &f.db,
        "CREATE TRIGGER independent_abort_binding BEFORE INSERT ON event_log WHEN NEW.kind='IntegrationOperationBound' BEGIN SELECT RAISE(ABORT,'independent admission fault'); END;",
    );
    assert!(
        f.api
            .start(&f.caller, &request(&f.revision, "retry", input()))
            .is_err()
    );
    for table in [
        "integration_operations",
        "flow_instances",
        "integration_controllers",
        "event_log",
    ] {
        assert_eq!(count(&f.db, table), 0);
    }
    sql_fault(&f.db, "DROP TRIGGER independent_abort_binding");
    assert!(f.start("retry").controller.is_some());
    assert_eq!(bindings(&f.db), 1);
    Store::open(&f.db).unwrap().verify_chain().unwrap();
}
#[test]
fn independent_two_simultaneous_starts_commit_one_flow_and_controller() {
    let f = Fixture::new();
    let barrier = Arc::new(Barrier::new(2));
    let mut threads = vec![];
    for _ in 0..2 {
        let db = f.db.clone();
        let p = f.principal.clone();
        let token = *f.token.expose_for_protected_storage();
        let rev = f.revision.clone();
        let gate = barrier.clone();
        threads.push(std::thread::spawn(move || {
            let mut api = Integration::open(&db).unwrap();
            let caller = api
                .authenticate(&p, &Credential::from_bytes(token))
                .unwrap();
            gate.wait();
            api.start(&caller, &request(&rev, "concurrent", input()))
                .unwrap()
        }));
    }
    let receipts: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(receipts[0].view.operation_id, receipts[1].view.operation_id);
    assert_eq!(
        receipts.iter().filter(|r| r.controller.is_some()).count(),
        1
    );
    assert_eq!(count(&f.db, "flow_instances"), 1);
    assert_eq!(bindings(&f.db), 1);
}

#[test]
fn independent_current_handles_recheck_revocation_epoch_and_phase() {
    for change in [
        "DELETE FROM integration_scopes",
        "UPDATE integration_principals SET enabled=0",
        "UPDATE integration_sessions SET phase='revoked'",
        "UPDATE integration_controllers SET epoch=2",
        "UPDATE integration_controllers SET phase='quiescing'",
        "UPDATE integration_controllers SET phase='fenced'",
        "UPDATE integration_controllers SET phase='detached'",
    ] {
        let mut f = Fixture::new();
        let receipt = f.start("guard-change");
        let mut owned = receipt.controller.as_ref().unwrap().open_store().unwrap();
        sql_fault(&f.db, change);
        let before = state(&f.db);
        assert!(
            owned
                .start_node(&node(&receipt.view.flow_id), "forbidden late callback")
                .is_err()
        );
        assert!(
            owned
                .terminate(
                    &receipt.view.flow_id,
                    FlowStatus::Cancelled,
                    "independent_cancel"
                )
                .is_err()
        );
        assert_eq!(before, state(&f.db));
    }
}
#[test]
fn independent_unguarded_store_cannot_mutate_managed_flow() {
    let mut f = Fixture::new();
    let receipt = f.start("managed");
    let mut plain = Store::open(&f.db).unwrap();
    let before = state(&f.db);
    assert!(plain.lock_flow(&receipt.view.flow_id).is_err());
    assert!(
        plain
            .start_node(&node(&receipt.view.flow_id), "no authority")
            .is_err()
    );
    assert!(
        plain
            .terminate(
                &receipt.view.flow_id,
                FlowStatus::Cancelled,
                "independent_cancel"
            )
            .is_err()
    );
    assert_eq!(before, state(&f.db));
    let mut owned = receipt.controller.as_ref().unwrap().open_store().unwrap();
    owned
        .start_node(&node(&receipt.view.flow_id), "authorized input")
        .unwrap();
    assert_ne!(before, state(&f.db));
}
#[test]
fn independent_dropping_controller_revokes_existing_connection_without_recovery() {
    let mut f = Fixture::new();
    let mut receipt = f.start("dropped");
    let mut owned = receipt.controller.as_ref().unwrap().open_store().unwrap();
    let mut probe = Store::open(&f.db).unwrap();
    assert!(matches!(
        probe.lock_flow(&receipt.view.operation_id),
        Err(Error::Busy)
    ));
    drop(receipt.controller.take());
    let before = state(&f.db);
    assert!(
        owned
            .start_node(&node(&receipt.view.flow_id), "late")
            .is_err()
    );
    assert_eq!(before, state(&f.db));
    drop(owned);
    let physical_lock = probe.lock_flow(&receipt.view.operation_id).unwrap();
    assert!(
        probe
            .terminate(
                &receipt.view.flow_id,
                FlowStatus::Cancelled,
                "independent_cancel"
            )
            .is_err()
    );
    let replay = f
        .api
        .start(&f.caller, &request(&f.revision, "dropped", input()))
        .unwrap();
    assert!(replay.controller.is_none());
    drop(physical_lock);
}
#[test]
fn independent_catalog_is_frozen_and_stored_rows_are_immutable() {
    let mut f = Fixture::new();
    let changed = definition(f.root.path(), "changed on disk, not retroactive");
    let first = f.start("frozen");
    let frozen = Store::open(&f.db)
        .unwrap()
        .flow(&first.view.flow_id)
        .unwrap();
    let Node::Agent(agent) = &frozen.definition.definition.nodes[0] else {
        panic!("unexpected node")
    };
    assert_eq!(agent.input.template, "original frozen prompt");
    let revision = f
        .api
        .register_workflow(WORKFLOW, &changed, f.root.path())
        .unwrap();
    assert_ne!(revision, f.revision);
    f.api
        .allow_workflow(&f.principal, WORKFLOW, &revision)
        .unwrap();
    assert!(matches!(
        f.api
            .start(&f.caller, &request(&revision, "frozen", input())),
        Err(Error::Conflict)
    ));
    let c = Connection::open(&f.db).unwrap();
    assert!(
        c.execute("UPDATE integration_catalog SET bundle='{}'", [])
            .is_err()
    );
    assert!(c.execute("DELETE FROM integration_operations", []).is_err());
}
#[test]
fn independent_credentials_and_binding_events_do_not_expose_private_material() {
    let mut f = Fixture::new();
    assert!(
        f.api
            .authenticate(&f.principal, &Credential::from_bytes([0; 32]))
            .is_err()
    );
    let token: String = f
        .token
        .expose_for_protected_storage()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!format!("{:?}", f.token).contains(&token));
    assert!(!format!("{:?}", f.caller).contains(&f.principal));
    let receipt = f.start("private");
    let public = serde_json::to_string(&receipt.view).unwrap();
    assert!(!public.contains("fingerprint"));
    let c = Connection::open(&f.db).unwrap();
    let(protected,verifier):(String,String)=c.query_row("SELECT o.request_fingerprint,p.credential_verifier FROM integration_operations o JOIN integration_principals p ON p.principal_id=o.principal_id",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let payload: String = c
        .query_row(
            "SELECT payload FROM event_log WHERE kind='IntegrationOperationBound'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&payload).unwrap(),
        json!({"version":1,"operation_id":receipt.view.operation_id,"revision":f.revision,"principal_id":f.principal,"session_id":c.query_row::<String,_,_>("SELECT session_id FROM integration_operations WHERE operation_id=?1",[&receipt.view.operation_id],|r|r.get(0)).unwrap()})
    );
    for value in [NOTE, protected.as_str(), verifier.as_str(), token.as_str()] {
        assert!(!payload.contains(value));
        assert!(!public.contains(value));
    }
    let other = Fixture::new();
    assert!(
        f.api
            .inspect(&other.caller, &receipt.view.operation_id)
            .is_err()
    );
    assert!(
        f.api
            .start(
                &other.caller,
                &request(&f.revision, "cross-installation", input())
            )
            .is_err()
    );
}
#[test]
fn independent_admission_bound_and_replay_do_not_create_ninth_slot() {
    let mut f = Fixture::new();
    let mut receipts = vec![];
    for index in 0..8 {
        receipts.push(f.start(&format!("cap-{index}")));
    }
    assert!(matches!(
        f.api
            .start(&f.caller, &request(&f.revision, "cap-nine", input())),
        Err(Error::Busy)
    ));
    assert_eq!(count(&f.db, "flow_instances"), 8);
    let replay = f
        .api
        .start(&f.caller, &request(&f.revision, "cap-0", input()))
        .unwrap();
    assert!(replay.controller.is_none());
    assert_eq!(replay.view.flow_id, receipts[0].view.flow_id);
    assert_eq!(bindings(&f.db), 8);
}
#[test]
fn independent_pre_migration_cached_statement_cannot_mutate_managed_root() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("old-cached.db");
    let loaded = definition(root.path(), "old ordinary flow");
    let mut legacy = Store::open(&db).unwrap();
    legacy
        .create_flow("legacy-proof", &loaded, &input(), root.path())
        .unwrap();
    drop(legacy);
    let old = Connection::open(&db).unwrap();
    old.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    let mut cached = old
        .prepare_cached("UPDATE node_instances SET status='running' WHERE id=?1")
        .unwrap();
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    let rev = api
        .register_workflow(WORKFLOW, &loaded, root.path())
        .unwrap();
    let (p, t) = api.create_principal().unwrap();
    api.allow_workflow(&p, WORKFLOW, &rev).unwrap();
    let caller = api.authenticate(&p, &t).unwrap();
    let receipt = api
        .start(&caller, &request(&rev, "old-connection", input()))
        .unwrap();
    let before = state(&db);
    let error = cached
        .execute([node(&receipt.view.flow_id)])
        .expect_err("old connection wrote managed state");
    let text = error.to_string();
    assert!(
        text.contains("no such function") && text.contains("acpflow_controller"),
        "must fail for missing real connection guard"
    );
    assert_eq!(before, state(&db));
    let mut current = Store::open(&db).unwrap();
    current
        .start_node("legacy-proof:a", "ordinary legacy remains functional")
        .unwrap();
    let mut owned = receipt.controller.as_ref().unwrap().open_store().unwrap();
    owned
        .start_node(&node(&receipt.view.flow_id), "new authorized connection")
        .unwrap();
}
#[test]
fn independent_association_corruption_is_detected_after_explicit_owner_fault() {
    use rusqlite::functions::FunctionFlags;
    for target in ["input", "fingerprint"] {
        let mut f = Fixture::new();
        let receipt = f.start("corruption");
        let c = Connection::open(&f.db).unwrap();
        if target == "input" {
            // A trusted-owner override is outside the authority threat model;
            // this fault tests subsequent authenticated association recovery.
            c.create_scalar_function("acpflow_controller", 10, FunctionFlags::SQLITE_UTF8, |_| {
                Ok(1_i64)
            })
            .unwrap();
            c.execute(
                "UPDATE flow_instances SET input=?2 WHERE id=?1",
                params![receipt.view.flow_id, "{\"job\":999}"],
            )
            .unwrap();
        } else {
            let sql: String = c
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE name='integration_guard_operation_update'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            c.execute_batch("DROP TRIGGER integration_guard_operation_update")
                .unwrap();
            c.execute(
                "UPDATE integration_operations SET request_fingerprint=?1",
                ["0".repeat(64)],
            )
            .unwrap();
            c.execute_batch(&sql).unwrap();
        }
        assert!(Store::open(&f.db).is_err());
        assert!(Store::open_read_only(&f.db).is_err());
    }
}

#[test]
fn independent_public_revision_collision_keeps_machine_binding() {
    let mut f = Fixture::new();
    let receipt = f
        .api
        .start(
            &f.caller,
            &request(
                &f.revision,
                "machine-collision",
                json!({"job":7,"token":f.revision}),
            ),
        )
        .unwrap();
    let restored = Store::open(&f.db).unwrap();
    restored.verify_chain().unwrap();
    let binding = restored
        .events_after(0)
        .unwrap()
        .into_iter()
        .find(|e| e.kind == "IntegrationOperationBound")
        .unwrap();
    assert_eq!(binding.payload["revision"], f.revision);
    assert_eq!(binding.payload["operation_id"], receipt.view.operation_id);
}

#[tokio::test]
async fn independent_real_engine_terminal_shutdown_releases_capacity_without_active_attach() {
    let mut f = Fixture::new();
    for index in 0..9 {
        let mut receipt = f.start(&format!("closed-{index}"));
        // This deliberately uses an actually missing Runtime command. A real
        // Engine reaches Failed with no spawned native child, then shuts down.
        // It is capacity/terminal-close evidence, not successful Agent business.
        let controller = receipt.controller.as_mut().unwrap();
        let outcome = controller.drive(Arc::new(|_| Ok(())), None).await.unwrap();
        assert_eq!(outcome.status, FlowStatus::Failed);
        assert!(controller.open_store().is_err());
        let c = Connection::open(&f.db).unwrap();
        let phase: String = c
            .query_row(
                "SELECT phase FROM integration_controllers WHERE operation_id=?1",
                [&receipt.view.operation_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(phase, "detached");
        let payload:String=c.query_row("SELECT payload FROM event_log WHERE flow_instance_id=?1 AND kind='IntegrationDriverDetached'",[&receipt.view.flow_id],|r|r.get(0)).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&payload).unwrap()["reason"],
            "terminal_shutdown"
        );
    }
    assert_eq!(count(&f.db, "flow_instances"), 9);
}

#[test]
fn independent_readonly_rollout_rejects_auto_grants_and_named_secrets() {
    use acpflow::definition::Permission;
    let mut f = Fixture::new();
    for mode in ["auto", "secret"] {
        let mut loaded = definition(f.root.path(), "unsupported profile");
        let Node::Agent(agent) = &mut loaded.definition.nodes[0] else {
            panic!("expected Agent")
        };
        if mode == "auto" {
            agent.permission = Permission::AutoApprove;
        } else {
            agent.secrets.push("never-injected-secret".into());
        }
        assert!(
            f.api
                .register_workflow(&format!("invalid-{mode}"), &loaded, f.root.path())
                .is_err()
        );
    }
    assert_eq!(count(&f.db, "integration_catalog"), 1);
    assert_eq!(count(&f.db, "integration_operations"), 0);
}

#[tokio::test]
async fn independent_unbalanced_persisted_spawn_ledger_keeps_terminal_controller_quarantined() {
    let mut f = Fixture::new();
    let mut receipt = f.start("uncertain-native-ledger");
    let controller = receipt.controller.as_mut().unwrap();
    let mut owned = controller.open_store().unwrap();
    // Deterministic ledger fault, not a claim that an actual process exists.
    // A fresh Engine cannot treat its own empty process map as global closure.
    owned
        .record(acpflow::event::NewEvent {
            event_id: "independent-uncertain-spawn".into(),
            flow_instance_id: receipt.view.flow_id.clone(),
            node_instance_id: None,
            kind: "process_spawned".into(),
            payload: json!({"pid":99999999}),
        })
        .unwrap();
    let result = controller.drive(Arc::new(|_| Ok(())), None).await;
    assert!(matches!(result, Err(Error::Busy)));
    let c = Connection::open(&f.db).unwrap();
    let phase: String = c
        .query_row(
            "SELECT phase FROM integration_controllers WHERE operation_id=?1",
            [&receipt.view.operation_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(phase, "active");
    let detached:i64=c.query_row("SELECT count(*) FROM event_log WHERE flow_instance_id=?1 AND kind='IntegrationDriverDetached'",[&receipt.view.flow_id],|r|r.get(0)).unwrap();
    assert_eq!(detached, 0);
}
