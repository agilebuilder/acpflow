//! Independent Windows secret-owner close oracle. No implementer test imports.
#![cfg(all(windows, feature = "test-hooks"))]
use super::*;
use crate::{
    acp::callback_scope::Scope as CallbackScope,
    agent_process::{CleanupReceipt, journal::LaunchRecord},
    definition::LoadedDefinition,
    integration::{
        control::Control,
        facade::{Caller, Integration},
        live::LiveController,
        native::SecretAgentHost,
        profile::LaunchProfile,
        request::Request,
    },
    vault::Vault,
};
use serde_json::json;
use std::{
    future::Future,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::Duration,
};

const PASS: &[u8] = b"independent-native-close-password";
const VALUE: &str = "public-native-context-value";
const NAME: &str = "ACPFLOW_FIXTURE_TOKEN";

fn required(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("explicit frozen executable required"));
    assert!(path.is_absolute() && path.is_file());
    path
}
fn parse(value: serde_json::Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
struct Lab {
    root: PathBuf,
    db: PathBuf,
    api: Integration,
    caller: Caller,
    request: Request,
    revision: String,
    reference: String,
}
impl Lab {
    fn new(label: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _retained = temp.keep();
        let evidence = required_directory("M3_SECRET_NATIVE_EVIDENCE");
        std::fs::write(
            evidence.join(format!("{label}-{}.json", uuid::Uuid::new_v4())),
            serde_json::to_vec(&json!({"root":root,"retained":true})).unwrap(),
        )
        .unwrap();
        let private = root.join("private");
        LaunchProfile::create_directory(&private).unwrap();
        let db = root.join("state.db");
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        super::super::upgrade::guard2(&db, &private.join("guard1.db")).unwrap();
        let vault = Vault::new(&db, &private.join("key.json")).unwrap();
        vault.initialize(PASS).unwrap();
        let reference = vault.register(NAME, VALUE, PASS).unwrap().revision;
        let helper = required("M3_SECRET_NATIVE_HELPER");
        let runtime = required("M3_SECRET_NATIVE_RUNTIME");
        let host =
            SecretAgentHost::windows(Arc::new(vault.unlock(PASS).unwrap()), &helper).unwrap();
        let mut api = Integration::open(&db)
            .unwrap()
            .with_secret_agent_host(host)
            .unwrap();
        let source = root.join("workflow.json");
        std::fs::write(&source,json!({"acpflow_version":"1","flow":{"id":"independent-secret-close","contract_version":"1"},
            "runtimes":{"actual":{"command":runtime,"secret_env_allowlist":[NAME]}},
            "nodes":[{"id":"agent","type":"agent","runtime":"actual","secrets":[NAME],"input":{"template":"TEST_ENV_WAIT"},"output_contract":{"structured":"none"}}],
            "edges":[{"id":"enter","from":"start","to":"agent"},{"id":"leave","from":"agent","to":"end"}]}).to_string()).unwrap();
        let loaded = LoadedDefinition::load(&source).unwrap();
        let revision = api
            .register_approval_workflow("native", &loaded, &root)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "native", &revision).unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let request = parse(
            json!({"v":1,"action":"start","workflow":"native","revision":revision,"input":{},"idempotencyKey":"one"}),
        );
        Self {
            root,
            db,
            api,
            caller,
            request,
            revision,
            reference,
        }
    }
    async fn run(mut self) -> Running {
        let receipt = self.api.start(&self.caller, &self.request).unwrap();
        let flow = receipt.view.flow_id;
        let operation = receipt.view.operation_id;
        let live = receipt
            .controller
            .unwrap()
            .into_live(&self.caller, Arc::new(|_| Ok(())), None)
            .unwrap();
        let control = live.control();
        let engine = live.retained_engine();
        let live = Arc::new(tokio::sync::Mutex::new(live));
        let owned = live.clone();
        let task = tokio::spawn(async move { owned.lock().await.drive_initial().await });
        let running = Running {
            lab: self,
            flow,
            operation,
            control,
            _engine: engine,
            _live: live,
            task: Some(task),
        };
        let marker = running.lab.root.join("secret-env-confirmed");
        tokio::time::timeout(Duration::from_secs(35), async {
            let mut poll = tokio::time::interval(Duration::from_millis(20));
            loop {
                match std::fs::read(&marker) {
                    Ok(bytes) if bytes == b"true" => break,
                    Ok(bytes) if bytes == b"false" => {
                        panic!("actual Runtime rejected injected environment")
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => panic!("fixture marker unreadable"),
                }
                poll.tick().await;
            }
        })
        .await
        .expect("real Runtime must confirm injection");
        assert!(!running.task.as_ref().unwrap().is_finished());
        let record = running.record();
        assert!(record.authorized && record.ready.is_some() && !record.closed);
        running
    }
}
fn required_directory(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("private evidence index required"));
    assert!(path.is_absolute());
    std::fs::create_dir_all(&path).unwrap();
    path
}
struct Running {
    lab: Lab,
    flow: String,
    operation: String,
    control: Control,
    _engine: Arc<crate::engine::Engine>,
    _live: Arc<tokio::sync::Mutex<LiveController>>,
    task: Option<tokio::task::JoinHandle<Result<crate::engine::Outcome>>>,
}
impl Running {
    fn read(&self) -> Store {
        Store::open_read_only(&self.lab.db).unwrap()
    }
    fn record(&self) -> LaunchRecord {
        let records = self.read().agent_launches(&self.flow).unwrap();
        assert_eq!(records.len(), 1);
        records.into_iter().next().unwrap()
    }
    async fn fence(&mut self) {
        let result = self.control.quarantine();
        assert!(result.is_ok() || matches!(result, Err(Error::Busy)));
        assert!(!self.control.authority.live.load(Ordering::Acquire));
        let task = self.task.take().unwrap();
        task.abort();
        assert!(matches!(task.await,Err(error) if error.is_cancelled()));
        self.control.quarantine().unwrap();
    }
    async fn stop(&mut self) {
        if self.task.is_some() {
            self.fence().await;
        }
        tokio::time::timeout(
            Duration::from_secs(35),
            self.control.stop_runtime_after_quarantine(),
        )
        .await
        .unwrap()
        .unwrap();
    }
    fn business(&self) -> Vec<String> {
        let store = self.read();
        let mut result=vec![store.connection.query_row("SELECT json_array(status,current_node_ids,definition_snapshot,input) FROM flow_instances WHERE id=?1",[&self.flow],|r|r.get(0)).unwrap()];
        let mut q=store.connection.prepare("SELECT json_array(id,status,attempt,input_snapshot,output_envelope,resume_token,error_class) FROM node_instances WHERE flow_instance_id=?1 ORDER BY id").unwrap();
        result.extend(
            q.query_map([&self.flow], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
        );
        result.extend(store.connection.prepare("SELECT json_array(node_id,name,vault_uuid,revision) FROM secret_bindings WHERE flow_instance_id=?1 ORDER BY node_id,name").unwrap().query_map([&self.flow],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap());
        result.extend(store.connection.prepare("SELECT json_array(revision,released) FROM secret_pins WHERE flow_instance_id=?1 ORDER BY revision").unwrap().query_map([&self.flow],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap());
        result
    }
    fn unchanged_nonterminal(&self, before: &[String]) {
        assert_eq!(self.business(), before);
        let store = self.read();
        store
            .consistent_read(|reader| {
                let events =
                    crate::store::verified_events(&reader.connection, reader.schema_version)?;
                crate::agent_process::journal::verify_events(&reader.connection, &events)
            })
            .unwrap();
        assert_eq!(
            store
                .connection
                .query_row("SELECT count(*) FROM code_runs", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .connection
                .query_row(
                    "SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND released=0",
                    [&self.flow],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .connection
                .query_row(
                    "SELECT phase FROM integration_controllers WHERE operation_id=?1",
                    [&self.operation],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "quiescing"
        );
        assert_operation_busy(&store, &self.operation);
        let events = store.events(Some(&self.flow)).unwrap();
        for event in &events {
            assert!(!matches!(
                event.kind.as_str(),
                "CancelRequested"
                    | "NodeComplete"
                    | "NodeFailed"
                    | "NodeCancelled"
                    | "FlowSucceeded"
                    | "FlowFailed"
                    | "IntegrationDriverDetached"
                    | "SecretPinsReleased"
            ));
        }
        assert!(!serde_json::to_string(&events).unwrap().contains(VALUE));
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = self.control.quarantine();
            task.abort();
        }
        if let Ok(store) = Store::open_read_only(&self.lab.db)
            && let Ok(records) = store.agent_launches(&self.flow)
        {
            for record in records {
                if !record.closed {
                    let _ = crate::agent_process::revoke_record(&record);
                }
            }
        }
        // Native revoke is fail-safe fixture teardown, never a close proof.
    }
}

fn assert_operation_busy(store: &Store, operation: &str) {
    let path = store.database_path();
    let existing = path
        .parent()
        .unwrap()
        .join("locks")
        .join(event::digest(path.to_string_lossy().as_bytes()))
        .join(format!("{}.lock", event::digest(operation.as_bytes())));
    assert!(
        existing.is_file(),
        "the exact existing driver namespace is required"
    );
    assert!(matches!(
        Store::maintenance_lock(path, operation),
        Err(Error::Busy)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g1_real_catalog_vault_binding_and_original_key_replay() {
    let mut run = Lab::new("g1").run().await;
    let store = run.read();
    let flow = store.flow(&run.flow).unwrap();
    let bindings = flow.definition.secret_bindings.as_ref().unwrap();
    assert_eq!(bindings.nodes["agent"][NAME], run.lab.reference);
    assert_eq!(bindings.nodes.len(), 1);
    assert_eq!(bindings.nodes["agent"].len(), 1);
    assert!(
        flow.definition
            .definition
            .nodes
            .iter()
            .all(|node| !matches!(node, crate::definition::Node::Code(_)))
    );
    let before = store.events(Some(&run.flow)).unwrap();
    drop(store);
    let mut locked = Integration::open(&run.lab.db).unwrap();
    let replay = locked.start(&run.lab.caller, &run.lab.request).unwrap();
    assert_eq!(replay.view.operation_id, run.operation);
    assert!(replay.controller.is_none());
    assert_eq!(
        serde_json::to_string(&before).unwrap(),
        serde_json::to_string(&run.read().events(Some(&run.flow)).unwrap()).unwrap()
    );
    let wrong = parse(
        json!({"v":1,"action":"start","workflow":"native","revision":run.lab.revision,"input":{"different":true},"idempotencyKey":"one"}),
    );
    assert!(locked.start(&run.lab.caller, &wrong).is_err());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g2_actual_stop_closes_only_native_obligation_and_retains_pins() {
    let mut run = Lab::new("g2").run().await;
    let before = run.business();
    let record = run.record();
    run.stop().await;
    let closed = run.record();
    assert!(closed.closed);
    assert_eq!(closed.nonce, record.nonce);
    assert_eq!(closed.ready, record.ready);
    run.unchanged_nonterminal(&before);
    let count = run
        .read()
        .events(Some(&run.flow))
        .unwrap()
        .iter()
        .filter(|e| e.kind == "AgentLaunchClosed")
        .count();
    assert_eq!(count, 1);
    run.stop().await;
    run.unchanged_nonterminal(&before);
    assert_eq!(
        run.read()
            .events(Some(&run.flow))
            .unwrap()
            .iter()
            .filter(|e| e.kind == "AgentLaunchClosed")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g3_callback_drain_and_native_credential_are_independent_proofs() {
    let mut run = Lab::new("g3").run().await;
    let record = run.record();
    let before = run.business();
    let scope = CallbackScope::registered(&record.nonce).unwrap().unwrap();
    let lease = scope.enter().unwrap();
    assert!(crate::agent_process::credential::vacant(&run.lab.db, &record.nonce).is_err());
    assert!(crate::acp::callback_scope::Drained::parent_exited(&record).is_err());
    run.fence().await;
    scope.seal().unwrap();
    assert!(scope.enter().is_err());
    let stop = run.control.clone();
    let pending = tokio::spawn(async move { stop.stop_runtime_after_quarantine().await });
    let mut drain = std::pin::pin!(scope.drain());
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(matches!(
            drain.as_mut().poll(cx),
            std::task::Poll::Pending
        )))
        .await
    );
    assert!(!run.record().closed);
    drop(lease);
    let drained = tokio::time::timeout(Duration::from_secs(35), drain)
        .await
        .unwrap()
        .unwrap();
    let mut wrong = record.clone();
    wrong.nonce = uuid::Uuid::new_v4().to_string();
    assert!(CleanupReceipt::confirm(&run.lab.db, &wrong, drained).is_err());
    tokio::time::timeout(Duration::from_secs(35), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(run.record().closed);
    run.unchanged_nonterminal(&before);
}

// G4/G5 use the existing private injected transport with a test-owned Journal.
// Catalog admission and Vault resolution are real; the callback borrows the real
// native-confirmed receipt synchronously before any Close is written. G2 above
// separately exercises the unmodified Engine coordinator end to end.
struct ProofJournal {
    control: Control,
    flow: String,
    node: String,
    fourth: bool,
    called: AtomicBool,
}
impl crate::acp::injected::Journal for ProofJournal {
    fn start(&self, origin: &crate::agent_process::LaunchOrigin) -> Result<()> {
        self.control.store()?.start_agent_launch(&self.node, origin)
    }
    fn own(&self, accepted: &crate::agent_process::Accepted) -> Result<()> {
        self.control.store()?.own_agent_launch(&self.flow, accepted)
    }
    fn authorize(&self, nonce: &str) -> Result<Option<crate::agent_process::LaunchPermit>> {
        self.control
            .store()?
            .authorize_agent_launch(&self.flow, nonce)
    }
    fn record(&self, nonce: &str) -> Result<Option<LaunchRecord>> {
        Ok(Store::open_read_only(&self.control.path)?
            .agent_launches(&self.flow)?
            .into_iter()
            .find(|record| record.nonce == nonce))
    }
    fn closed(&self, receipt: &CleanupReceipt) -> Result<()> {
        assert!(!self.called.swap(true, AtomicOrdering::AcqRel));
        let mut store = self.control.store()?;
        if self.fourth {
            scope_negatives(&mut store, &self.control, &self.flow, receipt);
        } else {
            receipt_outcomes(&mut store, &self.control, &self.flow, receipt);
        }
        close_native(&mut store, &self.control.authority, &self.flow, receipt)
    }
}
fn history(store: &Store) -> String {
    serde_json::to_string(&store.events(None).unwrap()).unwrap()
}
fn stage(tx: &Transaction<'_>, entry: &Event) {
    crate::store::insert_prepared(tx, entry).unwrap();
    crate::outbox::enqueue(tx, entry).unwrap();
    tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![entry.flow_instance_id, entry.seq, entry.hash, entry.ts],
    )
    .unwrap();
}
fn scope_negatives(store: &mut Store, control: &Control, flow: &str, proof: &CleanupReceipt) {
    let baseline = history(store);
    assert!(
        crate::agent_process::journal::native_close_event(&store.connection, "foreign-flow", proof)
            .is_err()
    );
    for case in [
        "absent",
        "missing",
        "mismatch",
        "extra",
        "extra-write",
        "reentrant",
        "statement-rollback",
        "cross-connection",
        "panic",
    ] {
        let context = store.integration_cleanup.clone();
        let other = if case == "cross-connection" {
            Some(control.store().unwrap())
        } else {
            None
        };
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let tx = store
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            native_identity(&tx, &control.authority, &[flow.to_string()]).unwrap();
            let events =
                crate::agent_process::journal::native_close_event(&tx, flow, proof).unwrap();
            assert_eq!(events.len(), 1);
            let entry = crate::store::prepare_uncommitted(&tx, &events[0], None, None).unwrap();
            if case == "absent" {
                assert!(crate::store::insert_prepared(&tx, &entry).is_err());
                return;
            }
            let mut changes = event_changes(&tx, &entry).unwrap();
            if case == "missing" {
                changes.remove(0);
            }
            if case == "mismatch" {
                changes[0].new.as_mut().unwrap()[0] = Cell::Integer(entry.seq + 1);
            }
            if case == "extra" {
                changes.push(event_changes(&tx, &entry).unwrap().remove(0));
            }
            let scope = Scope::install(&context, changes).unwrap();
            if case == "panic" {
                panic!("independent scoped unwind");
            }
            if case == "missing" || case == "mismatch" {
                assert!(crate::store::insert_prepared(&tx, &entry).is_err());
                assert!(scope.verify(&tx).is_err());
                return;
            }
            if case == "cross-connection" {
                let other = other.as_ref().unwrap();
                let key = event_changes(&tx, &entry).unwrap().remove(0).key();
                let arguments = (1..=key.0.len())
                    .map(|i| format!("?{i}"))
                    .collect::<Vec<_>>()
                    .join(",");
                assert_eq!(
                    other
                        .connection
                        .query_row(
                            &format!("SELECT acpflow_cleanup_expected({arguments})"),
                            rusqlite::params_from_iter(&key.0),
                            |row| row.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
                assert!(scope.verify(&tx).is_err());
                return;
            }
            if case == "reentrant" {
                assert!(Scope::install(&context, vec![]).is_err());
            }
            if case == "extra-write" {
                assert!(
                    tx.execute(
                        "UPDATE node_instances SET status='failed' WHERE flow_instance_id=?1",
                        [flow]
                    )
                    .is_err()
                );
            }
            if case == "statement-rollback" {
                tx.execute_batch("SAVEPOINT independent_statement").unwrap();
            }
            stage(&tx, &entry);
            if case == "statement-rollback" {
                tx.execute_batch(
                    "ROLLBACK TO independent_statement; RELEASE independent_statement",
                )
                .unwrap();
            }
            assert!(scope.verify(&tx).is_err());
        }));
        assert_eq!(attempt.is_err(), case == "panic");
        assert_eq!(
            store
                .connection
                .query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(history(store), baseline);
    }
}

async fn proof_callback_case(label: &str, fourth: bool) {
    let mut lab = Lab::new(label);
    let admitted = lab.api.start(&lab.caller, &lab.request).unwrap();
    let controller = admitted.controller.unwrap();
    let control = controller.control();
    let flow = controller.flow_id().to_string();
    let mut store = controller.open_store().unwrap();
    let node: String = store
        .connection
        .query_row(
            "SELECT id FROM node_instances WHERE flow_instance_id=?1 AND node_id='agent'",
            [&flow],
            |r| r.get(0),
        )
        .unwrap();
    store.start_node(&node, "TEST_ENV_WAIT").unwrap();
    store.start_agent_secret_guard(&node).unwrap();
    let actual_flow = store.flow(&flow).unwrap();
    let workspace = actual_flow.workspace;
    let frozen = actual_flow.definition;
    let bindings = frozen.secret_bindings.as_ref().unwrap();
    let unlocked = Vault::new(&lab.db, &lab.root.join("private/key.json"))
        .unwrap()
        .unlock(PASS)
        .unwrap();
    let references = bindings.nodes["agent"].clone();
    let values = references
        .iter()
        .map(|(name, revision)| {
            let reference = crate::vault::SecretReference {
                vault_uuid: bindings.vault_uuid.clone(),
                name: name.clone(),
                revision: revision.clone(),
            };
            let bytes = unlocked.resolve(&reference).unwrap();
            (name.clone(), String::from_utf8(bytes.to_vec()).unwrap())
        })
        .collect();
    let nonce = uuid::Uuid::new_v4().to_string();
    let scope = CallbackScope::new(nonce.clone()).unwrap();
    let journal = Arc::new(ProofJournal {
        control: control.clone(),
        flow: flow.clone(),
        node,
        fourth,
        called: AtomicBool::new(false),
    });
    let context = Arc::new(crate::acp::injected::Context {
        flow_id: flow.clone(),
        nonce,
        scope,
        database: lab.db.clone(),
        launcher: required("M3_SECRET_NATIVE_HELPER"),
        runtime: frozen.runtimes["actual"].clone(),
        workspace,
        deny: vec![],
        permission: crate::definition::Permission::Inherit,
        vault_uuid: bindings.vault_uuid.clone(),
        references,
        values,
        journal: journal.clone(),
    });
    let native = tokio::time::timeout(
        Duration::from_secs(35),
        crate::acp::injected::spawn(context),
    )
    .await
    .unwrap()
    .unwrap();
    let records = store.agent_launches(&flow).unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].authorized && !records[0].closed);
    drop(store);
    control.quarantine().unwrap();
    tokio::time::timeout(Duration::from_secs(35), native.finish())
        .await
        .unwrap()
        .unwrap();
    assert!(journal.called.load(AtomicOrdering::Acquire));
    assert!(
        Store::open_read_only(&lab.db)
            .unwrap()
            .agent_launches(&flow)
            .unwrap()[0]
            .closed
    );
    assert_operation_busy(
        &Store::open_read_only(&lab.db).unwrap(),
        controller.operation_id(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g4_exact_native_scope_rejects_extra_missing_and_rolled_back_rows() {
    proof_callback_case("g4", true).await;
}

fn receipt_outcomes(store: &mut Store, control: &Control, flow: &str, proof: &CleanupReceipt) {
    let original = history(store);
    let held = control.authority.lock.lock().unwrap();
    let operation = held.as_ref().unwrap();
    assert!(operation.proves(store.database_path(), &control.authority.operation));
    for commit_transaction in [false, true] {
        // Shared immutable borrow permits calling the actual reconciliation
        // helper while the real staged transaction is still uncommitted.
        let tx =
            Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate).unwrap();
        native_identity(&tx, &control.authority, &[flow.to_string()]).unwrap();
        let events = crate::agent_process::journal::native_close_event(&tx, flow, proof).unwrap();
        assert_eq!(events.len(), 1);
        let entry = crate::store::prepare_uncommitted(&tx, &events[0], None, None).unwrap();
        let context = store.integration_cleanup.clone();
        let scope = Scope::install(&context, event_changes(&tx, &entry).unwrap()).unwrap();
        stage(&tx, &entry);
        scope.verify(&tx).unwrap();
        let rows = scope.receipt().unwrap();
        let mut receipt = NativeCommitReceipt {
            operation,
            proof,
            ids: vec![flow.to_string()],
            flow: flow.to_string(),
            entry,
            rows,
        };
        assert_eq!(
            store
                .connection
                .query_row("SELECT acpflow_cleanup_mode()", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(reconcile_native(store, &control.authority, &receipt).is_err());
        if !commit_transaction {
            tx.rollback().unwrap();
            assert!(reconcile_native(store, &control.authority, &receipt).is_err());
            assert_eq!(history(store), original);
        } else {
            tx.commit().unwrap();
            reconcile_native(store, &control.authority, &receipt).unwrap();
            let good = receipt.entry.hash.clone();
            receipt.entry.hash = "0".repeat(64);
            assert!(reconcile_native(store, &control.authority, &receipt).is_err());
            receipt.entry.hash = good;
            let good = receipt.flow.clone();
            receipt.flow = "foreign-flow".into();
            assert!(reconcile_native(store, &control.authority, &receipt).is_err());
            receipt.flow = good;
            reconcile_native(store, &control.authority, &receipt).unwrap();
        }
    }
    drop(held);
    let committed = history(store);
    close_native(store, &control.authority, flow, proof).unwrap();
    assert_eq!(history(store), committed);
    assert_eq!(
        store
            .events(Some(flow))
            .unwrap()
            .iter()
            .filter(|event| event.kind == "AgentLaunchClosed")
            .count(),
        1
    );
    assert!(
        crate::agent_process::credential::vacant(
            store.database_path(),
            &store.agent_launches(flow).unwrap()[0].nonce
        )
        .is_err(),
        "the actual receipt must retain its native credential guard throughout reconciliation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g5_real_receipt_reconciles_only_committed_exact_snapshot_and_is_idempotent() {
    proof_callback_case("g5", false).await;
}
