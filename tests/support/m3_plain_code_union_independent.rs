//! Independent v0.16 component draft. NOT mounted, compiled, or qualified.
//! Intended mount: child of integration::cleanup::code_recovery, allowing
//! inspection of retained originals without a new production observation API.
//!
//! Stable product interfaces supplied by the product author on 2026-12-11:
//! PlainCodeHostFile::create/read, provision_plain_code_interactive,
//! open_with_plain_code_host, connect_with_plain_code_host; accepted Controller
//! already holds its actual worker pin and Owner.start_producer receives None.
//!
//! Three draft groups, each 180s / carrier whole 900s, current_thread (faults
//! are TLS); APIs still require calibration against the mixed implementation:
//! A. Genuine Agent -> Code supervisor owned barrier; cancel / close_once /
//!    abandoned external waiter variants. Owned is NOT payload-executed proof.
//! B. Original Q -> Code BlockConfirmation -> D BlockConfirmation; inspect
//!    original writer, attempt, lease, worker pin; explicit continuation only.
//! C. Genuine native-live Q unknown and genuine Code/D unknown: completed
//!    observer withholds and event/ledger snapshots remain unchanged. No fake
//!    receipt, Authority, positive SQL, process observer or new hook.
//! Internal form driver is a private LiveController carrier, NOT public mixed
//! MCP support. close_once is an Owner lifetime close, NOT whole ACP fault EOF.
//! After revocation and pause release the test explicitly joins the SAME actual
//! Engine before any continuation. This genuine join is not native/D evidence
//! and does NOT prove that Owner autonomously performs every join on whole EOF.
//! No Code500 retry, terminal-business+ReadyNone or whole M3 claim is made.
#![cfg(all(windows, feature = "test-hooks"))]

use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Integration},
        marked_owner::Owner,
        mcp_form::{Broker, Prompt},
        plain_code_host_file::PlainCodeHostFile,
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
        request::Request,
    },
};
use serde_json::{Value, json};
use std::time::Duration;
use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
use tokio::sync::mpsc;

const PAUSE_ENV: &str = "ACPFLOW_TEST_PAUSE";
const MARKER_ENV: &str = "ACPFLOW_TEST_MARKER";
const RELEASE_ENV: &str = "ACPFLOW_TEST_RELEASE";

fn selected(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed explicit input required"));
    assert!(path.is_absolute() && path.is_file());
    dunce::canonicalize(path).unwrap()
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

struct Fixture {
    root: PathBuf,
    worker: PathBuf,
    api: Integration,
    caller: Arc<Caller>,
    workflow: String,
    revision: String,
}
impl Fixture {
    fn new(mode: &str) -> Self {
        assert!(matches!(mode, "replay" | "no_replay"));
        let temp = tempfile::Builder::new()
            .prefix("acpflow-plain-code-union-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _retained = temp.keep();
        eprintln!("PLAIN_CODE_UNION_TASK_ROOT={}", root.display());
        let private = root.join("protected");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let launcher = root.join("launcher.exe");
        let worker = root.join("worker.exe");
        let peer = root.join("peer.py");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
        std::fs::copy(selected("M3_PLAIN_CODE_WORKER"), &worker).unwrap();
        std::fs::copy(selected("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        std::fs::write(
            root.join("response.schema.json"),
            serde_json::to_vec(&json!({
            "type":"object", "properties":{"action":{"type":"string"},
            "choice":{"type":"string"}},"required":["action","choice"],
            "additionalProperties":false}))
            .unwrap(),
        )
        .unwrap();
        let source = root.join("flow.json");
        std::fs::write(&source, serde_json::to_vec(&json!({
            "acpflow_version":"1", "flow":{"id":"plain_code_union","contract_version":"1"},
            "runtimes":{"peer":{"command":selected("M3_PLAIN_ACP_PYTHON"),
                "args":["-I","-B","-u",peer,mode,root.join("trace.jsonl"),root.join("boots")],
                "idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer",
                "permission":"require_approval","input":{"template":"Choose a synthetic public value."},
                "output_contract":{"structured":"json_final","schema_ref":"response.schema.json"},
                "limits":{"timeout":"30s"}},
                {"id":"compute","type":"code","input":{"source":"nodes.worker.output"},
                "code":"return 137;","limits":{"timeout_ms":5000}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"compute","from":"worker","to":"compute"},
                {"id":"end","from":"compute","to":"end"}]})).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&source).unwrap();
        let database = root.join("engine.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap();
        let host = private.join("host.json");
        PlainCodeHostFile::create(&host, &database, "worker", &launcher, &worker).unwrap();
        let questions = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,
            "nodes":{"worker":{"pick":{"non_secret":true,"schema":{"type":"object",
                "properties":{"choice":{"type":"string","enum":["alpha","beta"]}},
                "required":["choice"]}}}}}))
            .unwrap(),
        )
        .unwrap();
        let profile_path = private.join("profile.json");
        let catalog = LaunchProfile::provision_plain_code_interactive(
            &profile_path,
            &database,
            &[Registration {
                id: "plain_code_union",
                definition: &definition,
                workspace: &root,
            }],
            &questions,
            &host,
        )
        .unwrap();
        assert_eq!(catalog.len(), 1);
        let (profile, host) =
            LaunchProfile::open_with_plain_code_host(&profile_path, &host).unwrap();
        let (api, caller) = profile.connect_with_plain_code_host(&host).unwrap();
        Self {
            root,
            worker,
            api,
            caller: Arc::new(caller),
            workflow: catalog[0].workflow.clone(),
            revision: catalog[0].revision.clone(),
        }
    }
    async fn launch(
        &mut self,
        key: &str,
        pause_code: bool,
    ) -> (
        Arc<Owner>,
        String,
        String,
        mpsc::Receiver<Prompt>,
        Option<CodeBarrier>,
    ) {
        let receipt = self
            .api
            .start(
                &self.caller,
                &request(json!({"v":1,"action":"start",
            "workflow":self.workflow,"revision":self.revision,"input":{},"idempotencyKey":key})),
            )
            .unwrap();
        let controller = receipt.controller.expect("genuine new admitted Controller");
        let operation = controller.operation_id().to_owned();
        let flow = controller.flow_id().to_owned();
        let barrier = pause_code.then(|| CodeBarrier::new(&self.root, &flow));
        let owner = Owner::register(controller, self.caller.clone()).unwrap();
        let (prompts, receive) = mpsc::channel(8);
        let broker = Broker {
            caller: self.caller.clone(),
            prompts,
        };
        owner
            .start_producer(Arc::new(|_| Ok(())), None, move |live, path| {
                crate::integration::mcp_form::drive(live, path, broker)
            })
            .await
            .unwrap();
        (owner, operation, flow, receive, barrier)
    }
}

// Weak only across release: test-owned strong references must not keep the real
// FamilyLease/flow locks alive and invalidate the eventual release assertion.
struct RetainedIdentity {
    pending: std::sync::Weak<Pending>,
    lease: std::sync::Weak<FamilyLease>,
    connection: usize,
}
fn capture_retained(store: &Store, authority: &Arc<Authority>) -> RetainedIdentity {
    let pending = find(store, authority)
        .unwrap()
        .expect("actual Code pending");
    let body = pending.body.lock().unwrap();
    assert!(body.store.connection.is_autocommit());
    assert!(body.store.integration_cleanup.0.lock().unwrap().is_none());
    assert_ne!(
        std::ptr::from_ref(&body.store.connection),
        std::ptr::from_ref(&store.connection),
        "Code attempt owns its distinct original Store"
    );
    pending
        .lease
        .check_resources(&body.store, authority)
        .unwrap();
    assert!(!body.batch.done && body.batch.attempt.is_some() && !body.batch.proofs.is_empty());
    RetainedIdentity {
        pending: Arc::downgrade(&pending),
        lease: Arc::downgrade(&pending.lease),
        connection: std::ptr::from_ref(&body.store.connection) as usize,
    }
}
fn assert_same_retained(
    original: &RetainedIdentity,
    store: &Store,
    authority: &Arc<Authority>,
    confirmed: bool,
) {
    let pending = find(store, authority)
        .unwrap()
        .expect("original Code pending retained");
    let old = original.pending.upgrade().expect("same Pending");
    let lease = original.lease.upgrade().expect("same FamilyLease");
    assert!(Arc::ptr_eq(&pending, &old) && Arc::ptr_eq(&pending.lease, &lease));
    let body = pending.body.lock().unwrap();
    assert_eq!(
        std::ptr::from_ref(&body.store.connection) as usize,
        original.connection
    );
    assert!(body.store.connection.is_autocommit());
    assert!(body.store.integration_cleanup.0.lock().unwrap().is_none());
    pending
        .lease
        .check_resources(&body.store, authority)
        .unwrap();
    assert_eq!(body.batch.done, confirmed);
}
fn worker_pin_held(path: &Path) {
    let error = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .expect_err("actual worker pin excludes mutation after supervisor/producer join");
    assert_eq!(error.raw_os_error(), Some(32));
}
fn worker_pin_free(path: &Path) {
    drop(
        OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(path)
            .unwrap(),
    );
}

struct CodeBarrier {
    marker: PathBuf,
    release: PathBuf,
}
impl CodeBarrier {
    fn new(root: &Path, flow: &str) -> Self {
        let marker = root.join("code-owned.marker");
        let release = root.join("code-owned.release");
        assert!(!marker.exists() && !release.exists());
        let node = crate::store::node_instance_id(flow, "compute");
        // Each carrier invokes exactly one test in an isolated process.
        unsafe {
            std::env::set_var(PAUSE_ENV, format!("code-worker-owned:{node}"));
            std::env::set_var(MARKER_ENV, &marker);
            std::env::set_var(RELEASE_ENV, &release);
        }
        Self { marker, release }
    }
    fn release(&self) {
        std::fs::write(&self.release, b"release exact owned supervisor").unwrap();
    }
}
impl Drop for CodeBarrier {
    fn drop(&mut self) {
        // Panic must not leave a test-created pause blocking the real join.
        let _ = std::fs::write(&self.release, b"unblock fixture on exit");
        unsafe {
            std::env::remove_var(PAUSE_ENV);
            std::env::remove_var(MARKER_ENV);
            std::env::remove_var(RELEASE_ENV);
        }
    }
}
async fn at_owned_barrier(barrier: &CodeBarrier, receive: &mut mpsc::Receiver<Prompt>) {
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if barrier.marker.exists() {
                break;
            }
            tokio::select! {
                prompt=receive.recv()=>{
                    let prompt=prompt.expect("actual producer must remain alive until Code owned");
                    let schema=&prompt.params["requestedSchema"]["properties"];
                    let content=if schema.get("choice").is_some() {
                        json!({"choice":"alpha"})
                    } else {
                        assert!(schema.get("decision").is_some(),"only actual fixture forms");
                        json!({"decision":"approve"})
                    };
                    prompt.reply.send(json!({"action":"accept","content":content}))
                        .expect("actual pending form receiver");
                }
                _=tokio::task::yield_now()=>{}
            }
        }
    })
    .await
    .unwrap();
}
fn code_node(flow: &str) -> String {
    crate::store::node_instance_id(flow, "compute")
}
fn count(store: &Store, flow: &str, kind: &str) -> usize {
    store
        .events(Some(flow))
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .count()
}
fn cancel(f: &Fixture, owner: &Arc<Owner>, operation: &str) {
    owner
        .control()
        .cancel(
            &f.caller,
            &request(json!({"v":1,"action":"cancel",
        "operationId":operation,"controllerEpoch":owner.control().authority.epoch})),
        )
        .unwrap();
}
fn actual_active_code(f: &Fixture, flow: &str) -> u64 {
    let store = Store::open_read_only(f.api.store.database_path()).unwrap();
    assert_eq!(
        store
            .node(&crate::store::node_instance_id(flow, "worker"))
            .unwrap()
            .status,
        crate::state::NodeStatus::Succeeded,
        "real Agent must precede Code"
    );
    assert_eq!(count(&store, flow, "CodeEpisodeStarted"), 1);
    let ledger = store.code_ledger(&code_node(flow)).unwrap().unwrap();
    assert_eq!(ledger.episode_count, 1);
    assert_eq!(ledger.spent_ms, 0);
    assert!(ledger.episode.is_some() && ledger.owner.is_some());
    let reserved = ledger
        .reserved
        .iter()
        .map(|slice| slice.milliseconds)
        .sum::<u64>();
    assert!(reserved > 0);
    let launches = store.agent_launches(flow).unwrap();
    assert!(!launches.is_empty() && launches.iter().all(|launch| launch.closed));
    worker_pin_held(&f.worker);
    reserved
}
fn observer_withholds_unchanged(f: &Fixture, operation: &str) {
    let before = serde_json::to_value(f.api.store.events(None).unwrap()).unwrap();
    let nodes = f
        .api
        .store
        .nodes(&f.api.inspect(&f.caller, operation).unwrap().flow_id)
        .unwrap();
    let before_ledgers = nodes
        .iter()
        .map(|node| serde_json::to_value(f.api.store.code_ledger(&node.id).unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert!(
        crate::integration::mcp_observation::completed(&f.api, &f.caller, operation)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(f.api.store.events(None).unwrap()).unwrap(),
        before
    );
    let after_ledgers = nodes
        .iter()
        .map(|node| serde_json::to_value(f.api.store.code_ledger(&node.id).unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        after_ledgers, before_ledgers,
        "pure read must not settle Code"
    );
}
fn actual_final_release(f: &Fixture, owner: &Arc<Owner>, operation: &str, flow: &str) {
    assert!(
        owner.released(),
        "business/error task join alone is not cleanup proof"
    );
    let store = Store::open_read_only(f.api.store.database_path()).unwrap();
    assert_eq!(
        crate::integration::controller_history::read(&store.connection, operation)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert_eq!(count(&store, flow, "IntegrationDriverDetached"), 1);
    let launches = store.agent_launches(flow).unwrap();
    assert!(!launches.is_empty() && launches.iter().all(|launch| launch.closed));
    drop(Store::maintenance_lock(store.database_path(), operation).unwrap());
    drop(Store::maintenance_lock(store.database_path(), flow).unwrap());
    assert!(find(&store, &owner.control().authority).unwrap().is_none());
    worker_pin_free(&f.worker);
}

// Do not race cleanup against a still-paused native worker. The test first
// fences the actual producer, releases its pause, and consumes its actual join.
// Then it explicitly joins the same retained Engine (component scope only).
async fn stop_and_actual_join(owner: &Arc<Owner>, barrier: &CodeBarrier) {
    owner.request_stop();
    // Capture while the actual registered Owner still has its strong slot;
    // successful natural completion may release that slot before wait returns.
    let engine = owner
        .control()
        .quarantined_engine()
        .unwrap()
        .expect("same retained Engine");
    barrier.release();
    let _business_result = owner.wait().await;
    engine.stop_quarantined_driver().await.unwrap();
    drop(engine);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_plain_code_union_cancel_lifetime_close_and_waiter_drop() {
    tokio::time::timeout(Duration::from_secs(180), async {
        for mode in ["business_cancel", "lifetime_close", "dropped_waiter"] {
            let mut f = Fixture::new("no_replay");
            let (owner, operation, flow, mut receive, barrier) = f.launch(mode, true).await;
            let barrier = barrier.unwrap();
            at_owned_barrier(&barrier, &mut receive).await;
            actual_active_code(&f, &flow);
            if mode == "business_cancel" {
                cancel(&f, &owner, &operation);
            }
            if mode == "dropped_waiter" {
                let observing = owner.clone();
                let waiter = tokio::spawn(async move { observing.wait().await });
                tokio::task::yield_now().await;
                waiter.abort();
                assert!(matches!(waiter.await,Err(error) if error.is_cancelled()));
                assert!(!owner.released());
                assert!(
                    crate::integration::marked_owner::unreleased(
                        f.api.store.database_path(),
                        &operation
                    )
                    .unwrap()
                );
                worker_pin_held(&f.worker);
            }
            stop_and_actual_join(&owner, &barrier).await;
            // One explicit lifetime-close trigger may confirm a failure that
            // occurred before it. Never loop/retry a newly incurred failure.
            owner.close_once().await.unwrap();
            actual_final_release(&f, &owner, &operation, &flow);
            let snapshot = f.api.inspect(&f.caller, &operation).unwrap();
            if mode == "business_cancel" {
                assert_eq!(snapshot.status, crate::state::FlowStatus::Cancelled);
            } else {
                assert!(
                    !snapshot.status.terminal(),
                    "lifetime loss is not business cancellation"
                );
            }
            assert_eq!(count(&f.api.store, &flow, "CodeEpisodeStarted"), 1);
            let ledger = f.api.store.code_ledger(&code_node(&flow)).unwrap().unwrap();
            assert!(
                ledger.owner.is_none() && ledger.episode.is_none() && ledger.reserved.is_empty()
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn independent_plain_code_union_original_code_b_then_d_unknown_retains_writer_lease_pin() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut f = Fixture::new("no_replay");
        let (owner, operation, flow, mut receive, barrier) = f.launch("code-b-d", true).await;
        let barrier = barrier.unwrap();
        at_owned_barrier(&barrier, &mut receive).await;
        let reserved = actual_active_code(&f, &flow);
        cancel(&f, &owner, &operation);
        set_test_fault(TestFault::BlockConfirmation);
        stop_and_actual_join(&owner, &barrier).await;
        let authority = owner.control().authority.clone();
        // Q may have met the real supervisor's flow lock on the first attempt.
        // At most one explicit post-join confirmation reaches the reserved
        // Code fault. No wait error is treated as proof that the fault fired.
        if find(&f.api.store, &authority).unwrap().is_none() {
            owner.confirm_cleanup().await.unwrap();
            let _business_result = owner.wait().await;
        }
        let original = capture_retained(&f.api.store, &authority);
        assert!(!owner.released());
        assert_eq!(count(&f.api.store, &flow, "IntegrationDriverDetached"), 0);
        let ledger = f.api.store.code_ledger(&code_node(&flow)).unwrap().unwrap();
        assert_eq!(ledger.spent_ms, reserved);
        assert_eq!(count(&f.api.store, &flow, "CodeEpisodeRecovered"), 1);
        worker_pin_held(&f.worker);
        assert!(matches!(
            Store::maintenance_lock(f.api.store.database_path(), &flow),
            Err(Error::Busy)
        ));
        observer_withholds_unchanged(&f, &operation);
        crate::integration::cleanup::detach_commit_fault_for(
            &operation,
            crate::integration::cleanup::DetachCommitFault::BlockConfirmation,
        );
        owner.confirm_cleanup().await.unwrap();
        let _business_result = owner.wait().await;
        assert!(!owner.released());
        assert_same_retained(&original, &f.api.store, &authority, true);
        assert_eq!(
            count(&f.api.store, &flow, "IntegrationDriverDetached"),
            1,
            "D bytes may exist while its original observation is unknown"
        );
        worker_pin_held(&f.worker);
        assert!(matches!(
            Store::maintenance_lock(f.api.store.database_path(), &operation),
            Err(Error::Busy)
        ));
        assert!(matches!(
            Store::maintenance_lock(f.api.store.database_path(), &flow),
            Err(Error::Busy)
        ));
        observer_withholds_unchanged(&f, &operation);
        let before = serde_json::to_value(f.api.store.events(None).unwrap()).unwrap();
        owner.confirm_cleanup().await.unwrap();
        let _business_result = owner.wait().await;
        actual_final_release(&f, &owner, &operation, &flow);
        assert!(original.pending.upgrade().is_none());
        assert!(original.lease.upgrade().is_none());
        assert_eq!(
            serde_json::to_value(f.api.store.events(None).unwrap()).unwrap(),
            before,
            "confirmation observes original D; it must not write another Code recovery or D"
        );
        assert!(
            crate::integration::mcp_observation::completed(&f.api, &f.caller, &operation)
                .unwrap()
                .is_some(),
            "terminal cancelled plus complete union evidence is publishable"
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn independent_plain_code_union_native_q_unknown_and_legal_zero_code_read_gate() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut f = Fixture::new("replay");
        let (owner, operation, flow, mut receive, _barrier) =
            f.launch("native-before-code", false).await;
        let prompt = tokio::time::timeout(Duration::from_secs(45), receive.recv())
            .await
            .unwrap()
            .expect("real native question");
        assert!(
            prompt.params["requestedSchema"]["properties"]
                .get("choice")
                .is_some()
        );
        assert_eq!(count(&f.api.store, &flow, "QuestionRequested"), 1);
        assert_eq!(count(&f.api.store, &flow, "CodeEpisodeStarted"), 0);
        assert!(
            f.api
                .store
                .code_ledger(&code_node(&flow))
                .unwrap()
                .is_none()
        );
        let launches = f.api.store.agent_launches(&flow).unwrap();
        assert!(!launches.is_empty() && launches.iter().any(|launch| !launch.closed));
        cancel(&f, &owner, &operation);
        crate::integration::cleanup::authorized_detach::quiescing_fault_for(
            &operation,
            crate::integration::cleanup::authorized_detach::QuiescingFault::BlockConfirmation,
        );
        owner.request_stop();
        let _business_result = owner.wait().await;
        assert!(!owner.released());
        assert_eq!(count(&f.api.store, &flow, "IntegrationDriverQuiescing"), 1);
        assert_eq!(count(&f.api.store, &flow, "IntegrationDriverDetached"), 0);
        assert!(
            f.api
                .store
                .agent_launches(&flow)
                .unwrap()
                .iter()
                .any(|launch| !launch.closed)
        );
        worker_pin_held(&f.worker);
        observer_withholds_unchanged(&f, &operation);
        drop(prompt);
        let trace = std::fs::read(f.root.join("trace.jsonl")).unwrap();
        owner.confirm_cleanup().await.unwrap();
        let _business_result = owner.wait().await;
        actual_final_release(&f, &owner, &operation, &flow);
        assert_eq!(count(&f.api.store, &flow, "CodeEpisodeStarted"), 0);
        assert!(
            f.api
                .store
                .code_ledger(&code_node(&flow))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::fs::read(f.root.join("trace.jsonl")).unwrap(),
            trace,
            "cleanup does not redispatch the native prompt or skipped Code"
        );
        assert!(
            crate::integration::mcp_observation::completed(&f.api, &f.caller, &operation)
                .unwrap()
                .is_some(),
            "authenticated cancellation is legal zero-Code execution"
        );
    })
    .await
    .unwrap();
}
