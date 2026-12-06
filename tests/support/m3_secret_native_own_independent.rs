//! Independent Windows late-Owned oracle. Reuses only verifier-authored setup primitives.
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
    async fn begin(mut self) -> Running {
        let receipt = self.api.start(&self.caller, &self.request).unwrap();
        let flow = receipt.view.flow_id;
        let operation = receipt.view.operation_id;
        let barrier = Barrier::new(&self.root, &flow);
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
        let mut run = Running {
            lab: self,
            flow,
            operation,
            control,
            _engine: engine,
            _live: live,
            task: Some(task),
            barrier,
            scope: None,
        };
        tokio::time::timeout(Duration::from_secs(35), async {
            let mut poll = tokio::time::interval(Duration::from_millis(20));
            while !run.barrier.marker.is_file() {
                poll.tick().await;
            }
        })
        .await
        .expect("actual blocking accept marker required");
        let record = run.record();
        assert!(record.ready.is_none() && !record.authorized && !record.closed);
        let scope = CallbackScope::registered(&record.nonce).unwrap().unwrap();
        assert!(scope.accepted().unwrap().is_none());
        assert!(!run.task.as_ref().unwrap().is_finished());
        run.scope = Some(scope);
        run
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
    barrier: Barrier,
    scope: Option<Arc<CallbackScope>>,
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
        let _ = self.control.quarantine();
        self.barrier.release();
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

struct Barrier {
    marker: PathBuf,
    release: PathBuf,
}
impl Barrier {
    fn new(root: &std::path::Path, flow: &str) -> Self {
        let marker = root.join("accepted-marker");
        let release = root.join("accepted-release");
        // These Windows-only actors run one exact test per process. No value
        // enters the environment, and release remains set until process exit.
        unsafe {
            std::env::set_var(
                "ACPFLOW_TEST_PAUSE",
                format!("agent-native-accepted:{flow}"),
            );
            std::env::set_var("ACPFLOW_TEST_MARKER", &marker);
            std::env::set_var("ACPFLOW_TEST_RELEASE", &release);
        }
        Self { marker, release }
    }
    fn release(&self) {
        std::fs::write(&self.release, b"released").unwrap();
    }
}
impl Drop for Barrier {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.release, b"released");
    }
}
fn verify_late_close(run: &Running, before: &[String]) {
    run.unchanged_nonterminal(before);
    let events = run.read().events(Some(&run.flow)).unwrap();
    let kinds = events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>();
    for kind in [
        "AgentLaunchStarted",
        "AgentLaunchOwned",
        "AgentLaunchClosed",
    ] {
        assert_eq!(kinds.iter().filter(|v| **v == kind).count(), 1);
    }
    assert_eq!(
        kinds
            .iter()
            .filter(|v| **v == "AgentLaunchAuthorized")
            .count(),
        0
    );
    assert!(
        kinds
            .iter()
            .position(|v| *v == "AgentLaunchStarted")
            .unwrap()
            < kinds.iter().position(|v| *v == "AgentLaunchOwned").unwrap()
    );
    assert!(
        kinds.iter().position(|v| *v == "AgentLaunchOwned").unwrap()
            < kinds
                .iter()
                .position(|v| *v == "AgentLaunchClosed")
                .unwrap()
    );
    assert!(!run.lab.root.join("secret-env-confirmed").exists());
    let accepted = run.scope.as_ref().unwrap().accepted().unwrap().unwrap();
    assert_eq!(run.record().legacy_ready().unwrap(), Some(accepted.ready()));
    assert!(run.record().closed);
}
async fn wait_accepted(scope: &CallbackScope) -> Arc<crate::agent_process::Accepted> {
    tokio::time::timeout(Duration::from_secs(35), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            if let Some(proof) = scope.accepted().unwrap() {
                break proof;
            }
            poll.tick().await;
        }
    })
    .await
    .expect("the original entered producer must retain its actual Accepted")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn o1_real_producer_survives_parent_drop_before_retention() {
    let mut run = Lab::new("o1").begin().await;
    let before = run.business();
    let bindings = run
        .read()
        .flow(&run.flow)
        .unwrap()
        .definition
        .secret_bindings
        .unwrap();
    assert_eq!(bindings.nodes["agent"][NAME], run.lab.reference);
    assert_eq!(run.lab.revision.len(), 64);
    assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
    assert!(!run.control.authority.live.load(Ordering::Acquire));
    run.fence().await;
    let scope = run.scope.as_ref().unwrap().clone();
    scope.seal().unwrap();
    assert!(matches!(scope.enter(), Err(Error::AgentCancelled)));
    let mut drain = std::pin::pin!(scope.drain());
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(matches!(
            drain.as_mut().poll(cx),
            std::task::Poll::Pending
        )))
        .await
    );
    assert!(scope.accepted().unwrap().is_none());
    assert!(run.record().ready.is_none());
    assert!(!run.record().closed);
    run.barrier.release();
    tokio::time::timeout(Duration::from_secs(35), drain)
        .await
        .unwrap()
        .unwrap();
    let proof = scope.accepted().unwrap().unwrap();
    assert_eq!(proof.ready().nonce, run.record().nonce);
    run.stop().await;
    verify_late_close(&run, &before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn o2_busy_flow_lock_and_two_retirement_coordinators() {
    let mut run = Lab::new("o2").begin().await;
    let before = run.business();
    let scope = run.scope.as_ref().unwrap().clone();
    let retirement = scope.retire().await;
    assert!(matches!(run.control.quarantine(), Err(Error::Busy)));
    assert!(!run.control.authority.live.load(Ordering::Acquire));
    run.fence().await;
    scope.seal().unwrap();
    let read = run.read();
    let flow_lock = Store::maintenance_lock(read.database_path(), &run.flow).unwrap();
    run.barrier.release();
    let accepted = wait_accepted(&scope).await;
    let mut store = run.control.store().unwrap();
    let prior = serde_json::to_string(&store.events(None).unwrap()).unwrap();
    assert!(matches!(
        own_native(&mut store, &run.control.authority, &run.flow, &accepted),
        Err(Error::Busy)
    ));
    assert_eq!(
        serde_json::to_string(&store.events(None).unwrap()).unwrap(),
        prior
    );
    assert!(Arc::ptr_eq(&accepted, &scope.accepted().unwrap().unwrap()));
    assert!(!run.record().authorized);
    drop(flow_lock);
    drop(store);
    drop(read);
    {
        let first = run.control.stop_runtime_after_quarantine();
        let second = run.control.stop_runtime_after_quarantine();
        tokio::pin!(first, second);
        std::future::poll_fn(|cx| {
            assert!(matches!(first.as_mut().poll(cx), std::task::Poll::Pending));
            assert!(matches!(second.as_mut().poll(cx), std::task::Poll::Pending));
            std::task::Poll::Ready(())
        })
        .await;
        let database = run.read().database_path().to_owned();
        let nonce = run.record().nonce;
        let vacancy = tokio::time::timeout(Duration::from_secs(25), async {
            let mut poll = tokio::time::interval(Duration::from_millis(20));
            loop {
                match crate::agent_process::credential::vacant(&database, &nonce) {
                    Ok(guard) => break guard,
                    Err(Error::Busy) => {
                        poll.tick().await;
                    }
                    Err(_) => panic!("actual lifetime credential must remain authentic"),
                }
            }
        })
        .await
        .expect("native credentials must retire before waiting on the bookkeeping gate");
        assert_eq!(vacancy.file.metadata().unwrap().len(), 0);
        assert!(!run.record().closed);
        assert!(run.record().ready.is_none());
        // This is resource-progress evidence only. Do not hold our new reference
        // while allowing the actual close receipt to acquire its vacancy guard.
        drop(vacancy);
        drop(retirement);
        tokio::time::timeout(Duration::from_secs(40), async {
            tokio::try_join!(first, second)
        })
        .await
        .unwrap()
        .unwrap();
    }
    verify_late_close(&run, &before);
    let prior = serde_json::to_string(&run.read().events(None).unwrap()).unwrap();
    run.stop().await;
    assert_eq!(
        serde_json::to_string(&run.read().events(None).unwrap()).unwrap(),
        prior
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn o4_principal_revocation_does_not_reactivate_custody_or_business() {
    let mut run = Lab::new("o4").begin().await;
    let before = run.business();
    let principal = run.lab.caller.principal.clone();
    run.lab.api.revoke_principal(&principal).unwrap();
    assert!(
        run.lab
            .api
            .inspect(&run.lab.caller, &run.operation)
            .is_err()
    );
    assert!(
        run.lab
            .api
            .start(&run.lab.caller, &run.lab.request)
            .is_err()
    );
    run.fence().await;
    run.barrier.release();
    run.stop().await;
    verify_late_close(&run, &before);
    assert!(
        run.lab
            .api
            .inspect(&run.lab.caller, &run.operation)
            .is_err()
    );
    let mut old = run.control.store().unwrap();
    let before_authorize = own_history(&old);
    assert!(matches!(
        old.authorize_agent_launch(&run.flow, &run.record().nonce),
        Ok(None)
    ));
    assert_eq!(own_history(&old), before_authorize);
    let prior = serde_json::to_string(&run.read().events(None).unwrap()).unwrap();
    run.stop().await;
    assert_eq!(
        serde_json::to_string(&run.read().events(None).unwrap()).unwrap(),
        prior
    );
    assert_eq!(
        old.connection
            .query_row(
                "SELECT enabled FROM integration_principals WHERE principal_id=?1",
                [&principal],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

// Proof-level group: genuine admitted refs, real native acceptance, and original
// Started ordering. It does not substitute for O1/O2's actual Engine execution.
struct OwnJournal {
    control: Control,
    flow: String,
    node: String,
    scope: Arc<CallbackScope>,
    wrong: Option<Arc<crate::agent_process::Accepted>>,
    exercise: bool,
    completed: Arc<tokio::sync::Notify>,
    closed: AtomicBool,
}
impl crate::acp::injected::Journal for OwnJournal {
    fn start(&self, origin: &crate::agent_process::LaunchOrigin) -> Result<()> {
        self.control.store()?.start_agent_launch(&self.node, origin)
    }
    fn own(&self, proof: &crate::agent_process::Accepted) -> Result<()> {
        self.control.quarantine()?;
        self.scope.seal()?;
        let retained = self.scope.accepted()?.ok_or(Error::Busy)?;
        assert_eq!(retained.ready(), proof.ready());
        let mut store = self.control.store()?;
        if let Some(wrong) = &self.wrong {
            let before = own_history(&store);
            assert!(own_native(&mut store, &self.control.authority, &self.flow, wrong).is_err());
            assert_eq!(own_history(&store), before);
        }
        if self.exercise {
            own_scope_and_receipt(&mut store, &self.control, &self.flow, proof, &self.scope);
        } else {
            own_native(&mut store, &self.control.authority, &self.flow, proof)?;
        }
        assert!(Arc::ptr_eq(
            &retained,
            &self.scope.accepted()?.ok_or(Error::Busy)?
        ));
        Ok(())
    }
    fn authorize(&self, nonce: &str) -> Result<Option<crate::agent_process::LaunchPermit>> {
        assert!(
            self.control
                .store()?
                .authorize_agent_launch(&self.flow, nonce)
                .is_err()
        );
        Ok(None)
    }
    fn record(&self, nonce: &str) -> Result<Option<LaunchRecord>> {
        Ok(Store::open_read_only(&self.control.path)?
            .agent_launches(&self.flow)?
            .into_iter()
            .find(|record| record.nonce == nonce))
    }
    fn closed(&self, proof: &CleanupReceipt) -> Result<()> {
        close_native(
            &mut self.control.store()?,
            &self.control.authority,
            &self.flow,
            proof,
        )?;
        self.closed.store(true, AtomicOrdering::Release);
        self.completed.notify_one();
        Ok(())
    }
}
fn own_history(store: &Store) -> String {
    serde_json::to_string(&store.events(None).unwrap()).unwrap()
}
fn stage_own(tx: &Transaction<'_>, entry: &Event) {
    crate::store::insert_prepared(tx, entry).unwrap();
    crate::outbox::enqueue(tx, entry).unwrap();
    tx.execute(
        "UPDATE flow_instances SET last_event_seq=?2,last_event_hash=?3,updated_at=?4 WHERE id=?1",
        params![entry.flow_instance_id, entry.seq, entry.hash, entry.ts],
    )
    .unwrap();
}
fn own_scope_and_receipt(
    store: &mut Store,
    control: &Control,
    flow: &str,
    proof: &crate::agent_process::Accepted,
    callback: &CallbackScope,
) {
    let original = own_history(store);
    let retained = callback.accepted().unwrap().unwrap();
    for case in ["absent", "missing", "extra", "mismatch"] {
        let context = store.integration_cleanup.clone();
        {
            let tx = store
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            native_identity(&tx, &control.authority, &[flow.to_string()]).unwrap();
            let events = crate::agent_process::journal::native_own_event(&tx, flow, proof).unwrap();
            assert_eq!(events.len(), 1);
            let entry = crate::store::prepare_uncommitted(&tx, &events[0], None, None).unwrap();
            if case == "absent" {
                assert!(crate::store::insert_prepared(&tx, &entry).is_err());
            } else {
                let mut changes = event_changes(&tx, &entry).unwrap();
                if case == "missing" {
                    changes.remove(0);
                }
                if case == "extra" {
                    changes.push(event_changes(&tx, &entry).unwrap().remove(0));
                }
                if case == "mismatch" {
                    changes[0].new.as_mut().unwrap()[0] = Cell::Integer(entry.seq + 1);
                }
                let scope = Scope::install(&context, changes).unwrap();
                if case == "extra" {
                    stage_own(&tx, &entry);
                } else {
                    assert!(crate::store::insert_prepared(&tx, &entry).is_err());
                }
                assert!(scope.verify(&tx).is_err());
            }
        }
        assert_eq!(own_history(store), original);
        assert_eq!(
            store
                .connection
                .query_row("SELECT acpflow_cleanup_mode()", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(Arc::ptr_eq(
            &retained,
            &callback.accepted().unwrap().unwrap()
        ));
    }
    let held = control.authority.lock.lock().unwrap();
    let operation = held.as_ref().unwrap();
    assert!(operation.proves(store.database_path(), &control.authority.operation));
    for commit_transaction in [false, true] {
        let tx =
            Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate).unwrap();
        let events = crate::agent_process::journal::native_own_event(&tx, flow, proof).unwrap();
        assert_eq!(events.len(), 1);
        let entry = crate::store::prepare_uncommitted(&tx, &events[0], None, None).unwrap();
        let context = store.integration_cleanup.clone();
        let scope = Scope::install(&context, event_changes(&tx, &entry).unwrap()).unwrap();
        stage_own(&tx, &entry);
        scope.verify(&tx).unwrap();
        let rows = scope.receipt().unwrap();
        let mut receipt = NativeOwnCommitReceipt {
            operation,
            proof,
            ids: vec![flow.to_string()],
            flow: flow.to_string(),
            entry,
            rows,
        };
        assert!(reconcile_native_own(store, &control.authority, &receipt).is_err());
        if commit_transaction {
            tx.commit().unwrap();
            reconcile_native_own(store, &control.authority, &receipt).unwrap();
            let hash = receipt.entry.hash.clone();
            receipt.entry.hash = "0".repeat(64);
            assert!(reconcile_native_own(store, &control.authority, &receipt).is_err());
            receipt.entry.hash = hash;
            reconcile_native_own(store, &control.authority, &receipt).unwrap();
        } else {
            tx.rollback().unwrap();
            assert!(reconcile_native_own(store, &control.authority, &receipt).is_err());
            assert_eq!(own_history(store), original);
        }
        assert!(Arc::ptr_eq(
            &retained,
            &callback.accepted().unwrap().unwrap()
        ));
    }
    drop(held);
    let before = own_history(store);
    own_native(store, &control.authority, flow, proof).unwrap();
    assert_eq!(own_history(store), before);
    assert_eq!(
        store
            .events(Some(flow))
            .unwrap()
            .iter()
            .filter(|event| event.kind == "AgentLaunchOwned")
            .count(),
        1
    );
}
async fn proof_operation(
    lab: &mut Lab,
    key: &str,
    wrong: Option<Arc<crate::agent_process::Accepted>>,
    exercise: bool,
) -> Arc<crate::agent_process::Accepted> {
    let request = parse(
        json!({"v":1,"action":"start","workflow":"native","revision":lab.revision,"input":{},"idempotencyKey":key}),
    );
    let admitted = lab.api.start(&lab.caller, &request).unwrap();
    let controller = admitted.controller.unwrap();
    let control = controller.control();
    let flow = controller.flow_id().to_string();
    let mut store = controller.open_store().unwrap();
    let node: String = store
        .connection
        .query_row(
            "SELECT id FROM node_instances WHERE flow_instance_id=?1 AND node_id='agent'",
            [&flow],
            |row| row.get(0),
        )
        .unwrap();
    store.start_node(&node, "TEST_ENV_WAIT").unwrap();
    store.start_agent_secret_guard(&node).unwrap();
    let actual = store.flow(&flow).unwrap();
    let workspace = actual.workspace;
    let frozen = actual.definition;
    let bindings = frozen.secret_bindings.as_ref().unwrap();
    let references = bindings.nodes["agent"].clone();
    let unlocked = Vault::new(&lab.db, &lab.root.join("private/key.json"))
        .unwrap()
        .unlock(PASS)
        .unwrap();
    let values = references
        .iter()
        .map(|(name, revision)| {
            let reference = crate::vault::SecretReference {
                vault_uuid: bindings.vault_uuid.clone(),
                name: name.clone(),
                revision: revision.clone(),
            };
            let value = unlocked.resolve(&reference).unwrap();
            (name.clone(), String::from_utf8(value.to_vec()).unwrap())
        })
        .collect();
    let nonce = uuid::Uuid::new_v4().to_string();
    let scope = CallbackScope::new(nonce.clone()).unwrap();
    let completed = Arc::new(tokio::sync::Notify::new());
    let journal = Arc::new(OwnJournal {
        control: control.clone(),
        flow: flow.clone(),
        node,
        scope: scope.clone(),
        wrong,
        exercise,
        completed: completed.clone(),
        closed: AtomicBool::new(false),
    });
    let context = Arc::new(crate::acp::injected::Context {
        flow_id: flow.clone(),
        nonce,
        scope: scope.clone(),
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
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(35),
            crate::acp::injected::spawn(context)
        )
        .await
        .unwrap(),
        Err(Error::AgentCancelled)
    ));
    tokio::time::timeout(Duration::from_secs(35), completed.notified())
        .await
        .unwrap();
    assert!(journal.closed.load(AtomicOrdering::Acquire));
    let read = Store::open_read_only(&lab.db).unwrap();
    let records = read.agent_launches(&flow).unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].closed && !records[0].authorized);
    assert_operation_busy(&read, controller.operation_id());
    assert!(!lab.root.join("secret-env-confirmed").exists());
    scope.accepted().unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn o3_actual_proof_origin_and_exact_own_receipt() {
    let mut lab = Lab::new("o3");
    let other = proof_operation(&mut lab, "other", None, false).await;
    let actual = proof_operation(&mut lab, "actual", Some(other.clone()), true).await;
    assert_ne!(actual.ready().nonce, other.ready().nonce);
}
