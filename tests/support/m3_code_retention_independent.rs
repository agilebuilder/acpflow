//! Independently authored owned Code cleanup proof/attempt retention.
//! Actual guarded admission, ledger APIs and file/flow locks; no worker process.
use super::*;
use crate::{
    code::{DenySecrets, frozen::FrozenInputs, lifetime},
    definition::{LoadedDefinition, Node},
    engine::Engine,
    integration::{
        facade::{Controller, Credential, Integration},
        request::Request,
    },
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use serde_json::json;
use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt, path::PathBuf, sync::Arc};
const NONCE: &str = "875f6a8bff7e412daab3446efb182dc0";
struct Lab {
    api: Integration,
    principal: String,
    credential: Credential,
    controller: Controller,
    engine: Arc<Engine>,
    store: Store,
    node: String,
    path: PathBuf,
    lifetime_path: PathBuf,
    lifetime_identity: lifetime::Identity,
    guard: Option<lifetime::Guard>,
    h: u64,
}
fn fixture(limit: u64) -> Lab {
    let task = tempfile::Builder::new()
        .prefix("acpflow-code-retention-independent-")
        .tempdir()
        .unwrap();
    let base = dunce::canonicalize(task.path()).unwrap();
    let _retained = task.keep();
    eprintln!("CODE_RETENTION_TASK_ROOT={}", base.display());
    let path = base.join("state.db");
    drop(Integration::setup(Store::open(&path).unwrap()).unwrap());
    let backup = base.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    crate::integration::upgrade::guard2(&path, &backup.join("original.db")).unwrap();
    let source = base.join("flow.json");
    std::fs::write(&source,json!({"acpflow_version":"1","flow":{"id":"code_retention","contract_version":"1"},"runtimes":{},
        "nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return 41;","limits":{"timeout_ms":limit}}],
        "edges":[{"id":"enter","from":"start","to":"compute"},{"id":"leave","from":"compute","to":"end"}]}).to_string()).unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::open(&path).unwrap();
    let revision = api
        .register_workflow("retention", &definition, &base)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "retention", &revision)
        .unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let command=Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"retention","revision":revision,"input":{"n":41},"idempotencyKey":"independent-retention"})).unwrap()).unwrap();
    let mut controller = api.start(&caller, &command).unwrap().controller.unwrap();
    let engine = controller.make_engine(Arc::new(|_| Ok(())), None).unwrap();
    let mut store = controller.open_store().unwrap();
    let path = store.database_path().to_owned();
    let node = crate::store::node_instance_id(controller.flow_id(), "compute");
    let code = match &definition.definition.nodes[0] {
        Node::Code(code) => code,
        _ => panic!("Code fixture"),
    };
    let frozen = FrozenInputs::prepare(code, json!({"n":41}), &base, &DenySecrets);
    assert!(frozen.preparation_error.is_none());
    store
        .start_node(&node, &crate::event::encode(&frozen).unwrap())
        .unwrap();
    store.initialize_code(&node).unwrap();
    let lifetime_path = store.code_lifetime_path(NONCE).unwrap();
    let guard = lifetime::create(&lifetime_path).unwrap();
    let lifetime_identity = guard.identity.clone();
    let slices = store
        .start_code_episode(&node, NONCE, lifetime_identity.clone())
        .unwrap();
    let h = slices.iter().map(|s| s.milliseconds).sum();
    assert!(store.code_ledger(&node).unwrap().unwrap().owner.is_none());
    Lab {
        api,
        principal,
        credential,
        controller,
        engine,
        store,
        node,
        path,
        lifetime_path,
        lifetime_identity,
        guard: Some(guard),
        h,
    }
}
fn fenced(lab: &mut Lab) {
    drop(lab.guard.take());
    lab.controller.control().quarantine().unwrap();
}
fn guard_held(path: &std::path::Path) {
    let error = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .expect_err("actual retained lifetime Guard must exclude another opener");
    assert_eq!(error.raw_os_error(), Some(32));
}
fn guard_free(path: &std::path::Path, id: &lifetime::Identity) {
    drop(lifetime::confirm(path, id).unwrap());
}
fn count(store: &Store, flow: &str, kind: &str) -> usize {
    store
        .events(Some(flow))
        .unwrap()
        .iter()
        .filter(|e| e.kind == kind)
        .count()
}
fn unchanged_frozen(store: &Store, flow: &str) -> (String, String, String) {
    store
        .connection
        .query_row(
            "SELECT definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
            [flow],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}
fn recovered_once(lab: &Lab, expected_cancel: bool) {
    lab.store.verify_chain().unwrap();
    let ledger = lab.store.code_ledger(&lab.node).unwrap().unwrap();
    assert_eq!(ledger.spent_ms, lab.h);
    assert!(ledger.episode.is_none() && ledger.owner.is_none() && ledger.reserved.is_empty());
    assert_eq!(
        count(&lab.store, lab.controller.flow_id(), "CodeEpisodeRecovered"),
        1
    );
    assert_eq!(ledger.episode_count, 1);
    if expected_cancel {
        assert_eq!(
            lab.store.flow(lab.controller.flow_id()).unwrap().status,
            FlowStatus::Cancelled
        );
        assert_eq!(
            lab.store.node(&lab.node).unwrap().status,
            NodeStatus::Cancelled
        );
    }
}
fn clean_pending(pending: &Arc<Pending>) {
    let body = pending.body.lock().unwrap();
    assert!(body.store.connection.is_autocommit());
    assert!(body.store.integration_cleanup.0.lock().unwrap().is_none());
    assert!(!pending.authority.live.load(Ordering::Acquire));
    pending
        .lease
        .check_resources(&body.store, &pending.authority)
        .unwrap();
}
fn pending_connection(pending: &Arc<Pending>) -> *const rusqlite::Connection {
    let body = pending.body.lock().unwrap();
    std::ptr::from_ref(&body.store.connection)
}
#[tokio::test(flavor = "current_thread")]
async fn independent_code_retention_same_process_three_faults_hold_actual_proofs_and_original_store()
 {
    for fault in [
        TestFault::AbortBeforeCommit,
        TestFault::LoseObservation,
        TestFault::BlockConfirmation,
    ] {
        let mut lab = fixture(200);
        fenced(&mut lab);
        let authority = lab.controller.authority.clone();
        let frozen = unchanged_frozen(&lab.store, lab.controller.flow_id());
        let before = lab.store.code_ledger(&lab.node).unwrap().unwrap();
        set_test_fault(fault);
        let first = recover(&mut lab.store, &authority);
        let pending = find(&lab.store, &authority).unwrap().unwrap();
        let original = pending_connection(&pending);
        match fault {
            TestFault::AbortBeforeCommit => {
                assert!(matches!(first, Err(Error::Storage)));
                assert_eq!(lab.store.code_ledger(&lab.node).unwrap().unwrap(), before);
                clean_pending(&pending);
                guard_held(&lab.lifetime_path);
                {
                    let body = pending.body.lock().unwrap();
                    assert!(!body.batch.done && body.batch.attempt.is_some());
                    assert_eq!(body.batch.proofs.len(), 1);
                }
                assert!(matches!(
                    recover(&mut lab.store, &authority),
                    Err(Error::Busy)
                ));
                assert_eq!(lab.store.code_ledger(&lab.node).unwrap().unwrap(), before);
                guard_held(&lab.lifetime_path);
                assert!(pending.body.lock().unwrap().batch.attempt.is_none());
                recover(&mut lab.store, &authority).unwrap();
            }
            TestFault::LoseObservation => {
                first.unwrap();
            }
            TestFault::BlockConfirmation => {
                assert!(matches!(first, Err(Error::Busy)));
                recovered_once(&lab, false);
                guard_held(&lab.lifetime_path);
                clean_pending(&pending);
                assert!(ensure_confirmed(&lab.store, &authority).is_err());
                assert!(
                    super::super::detached::closed_snapshot(
                        &lab.store,
                        &authority,
                        pending.lease.ids()
                    )
                    .is_err()
                );
                let weak = Arc::downgrade(&pending);
                drop(pending);
                // The opened caller Store can disappear; the actual Pending owns
                // the distinct original Store/proof and genuine shared lease.
                drop(lab.store);
                let actual = weak.upgrade().expect("registry lost positive attempt");
                guard_held(&lab.lifetime_path);
                assert_eq!(pending_connection(&actual), original);
                assert!(resume_path(&lab.path, &authority).unwrap().unwrap().is_ok());
                lab.store = lab.controller.control().store().unwrap();
                assert!(Arc::ptr_eq(
                    &find(&lab.store, &authority).unwrap().unwrap(),
                    &actual
                ));
            }
        }
        let pending = find(&lab.store, &authority).unwrap().unwrap();
        assert_eq!(pending_connection(&pending), original);
        clean_pending(&pending);
        assert!(pending.body.lock().unwrap().batch.done);
        guard_free(&lab.lifetime_path, &lab.lifetime_identity);
        recovered_once(&lab, false);
        assert_eq!(
            lab.store.node(&lab.node).unwrap().status,
            NodeStatus::Running
        );
        assert!(!lab.store.code_ledger(&lab.node).unwrap().unwrap().sealed);
        assert_eq!(
            unchanged_frozen(&lab.store, lab.controller.flow_id()),
            frozen
        );
        assert!(retained_fence(&lab.path, &authority).unwrap());
        assert!(release_completed(&lab.store, &authority).is_err());
        assert!(Store::maintenance_lock(&lab.path, lab.controller.flow_id()).is_err());
        recover(&mut lab.store, &authority).unwrap();
        recovered_once(&lab, false);
        drop(pending);
        lab.controller
            .control()
            .detach_owned_checkpoint(lab.engine.clone())
            .await
            .unwrap();
        assert!(find(&lab.store, &authority).unwrap().is_none());
        assert_eq!(
            crate::integration::controller_history::read(
                &lab.store.connection,
                lab.controller.operation_id()
            )
            .unwrap()
            .phase,
            crate::integration::facade::ControllerPhase::Detached
        );
    }
}
#[tokio::test(flavor = "current_thread")]
async fn independent_code_retention_cold_shared_lease_unknown_blocks_detached_until_confirmed() {
    use crate::integration::cleanup::cold_owner::fencing::Recovery;
    let mut lab = fixture(200);
    drop(lab.guard.take());
    let operation = lab.controller.operation_id().to_owned();
    let flow = lab.controller.flow_id().to_owned();
    let installation = lab.controller.authority.installation.clone();
    let path = lab.path.clone();
    let node = lab.node.clone();
    let h = lab.h;
    let lifetime_path = lab.lifetime_path.clone();
    let lifetime_identity = lab.lifetime_identity.clone();
    let Lab {
        api,
        principal,
        credential,
        controller,
        engine,
        store,
        ..
    } = lab;
    drop(store);
    drop(engine);
    drop(controller);
    let recovery = Recovery::begin(&path, &installation, &operation, 1).unwrap();
    recovery.fence().unwrap();
    set_test_fault(TestFault::BlockConfirmation);
    assert!(matches!(recovery.recover_code(), Err(Error::Busy)));
    let ledger = api.store.code_ledger(&node).unwrap().unwrap();
    assert_eq!(ledger.spent_ms, h);
    assert!(ledger.episode.is_none());
    guard_held(&lifetime_path);
    assert!(matches!(recovery.finish(), Err(Error::Busy)));
    assert_eq!(count(&api.store, &flow, "IntegrationDriverDetached"), 0);
    let weak = Arc::downgrade(&recovery);
    drop(recovery);
    let actual = weak.upgrade().unwrap();
    assert!(Store::maintenance_lock(&path, &operation).is_err());
    assert!(Store::maintenance_lock(&path, &flow).is_err());
    let same = Recovery::begin(&path, &installation, &operation, 1).unwrap();
    assert!(Arc::ptr_eq(&actual, &same));
    same.recover_code().unwrap();
    guard_free(&lifetime_path, &lifetime_identity);
    assert_eq!(count(&api.store, &flow, "CodeEpisodeRecovered"), 1);
    same.finish().unwrap();
    assert_eq!(count(&api.store, &flow, "IntegrationDriverDetached"), 1);
    drop(Store::maintenance_lock(&path, &operation).unwrap());
    drop(Store::maintenance_lock(&path, &flow).unwrap());
    api.store.verify_chain().unwrap();
    // Fresh acquisition is a separate explicit operation, never a side effect
    // of cleanup. Use the existing same principal with a newly authenticated session.
    let mut api = api;
    let fresh = api.authenticate(&principal, &credential).unwrap();
    let attach = Request::parse(
        &serde_json::to_vec(
            &json!({"v":1,"action":"attach","operationId":operation,"controllerEpoch":1}),
        )
        .unwrap(),
    )
    .unwrap();
    let acquired = api
        .begin_detached_acquisition(&fresh, &attach)
        .unwrap()
        .confirm(&fresh)
        .unwrap();
    assert_eq!(acquired.epoch(), 2);
    assert_eq!(api.store.code_ledger(&node).unwrap().unwrap().spent_ms, h);
    assert_eq!(count(&api.store, &flow, "CodeEpisodeRecovered"), 1);
    drop(acquired);
}
#[tokio::test(flavor = "current_thread")]
async fn independent_code_retention_lease_same_actual_locks_and_wrong_context_refusal() {
    let mut lab = fixture(200);
    fenced(&mut lab);
    let authority = lab.controller.authority.clone();
    let lease = FamilyLease::acquire(&lab.store, &authority).unwrap();
    let same = FamilyLease::acquire(&lab.store, &authority).unwrap();
    assert!(Arc::ptr_eq(&lease, &same));
    assert!(Arc::ptr_eq(&lease.locks()[0], &same.locks()[0]));
    assert_eq!(lease.ids(), &[lab.controller.flow_id().to_owned()]);
    assert!(Store::maintenance_lock(&lab.path, lab.controller.flow_id()).is_err());
    let other = fixture(200);
    let before = lab.store.code_ledger(&lab.node).unwrap().unwrap();
    assert!(
        lease
            .check_resources(&other.store, &other.controller.authority)
            .is_err()
    );
    *lab.store.integration_context.lock().unwrap() = Some(other.controller.authority.clone());
    assert!(lease.check(&lab.store, &authority).is_err());
    *lab.store.integration_context.lock().unwrap() = Some(authority.clone());
    lease.check(&lab.store, &authority).unwrap();
    let unrelated = Store::maintenance_lock(&lab.path, "unrelated_flow").unwrap();
    let forged = FamilyLease::from_retained(
        &lab.store,
        &authority,
        lease.ids().to_vec(),
        vec![Arc::new(unrelated)],
    );
    assert!(
        forged.is_err(),
        "a real lock on another target is not a replacement proof"
    );
    assert_eq!(lab.store.code_ledger(&lab.node).unwrap().unwrap(), before);
    // Same database, same actual Authority and same actual family lease
    // still do not turn a different SQL connection into the original writer.
    let mut batch = Batch::discover(&lab.store, &authority, &lease).unwrap();
    let reopened = Store::open_existing_integration(&lab.path).unwrap();
    *reopened.integration_context.lock().unwrap() = Some(authority.clone());
    assert!(!Arc::ptr_eq(
        &lab.store.integration_cleanup.0,
        &reopened.integration_cleanup.0
    ));
    let events = crate::event::encode(&lab.store.events(None).unwrap()).unwrap();
    assert!(matches!(
        batch.advance(&reopened, &authority, &lease),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(lab.store.code_ledger(&lab.node).unwrap().unwrap(), before);
    assert_eq!(
        crate::event::encode(&lab.store.events(None).unwrap()).unwrap(),
        events
    );
    batch.advance(&lab.store, &authority, &lease).unwrap();
    recovered_once(&lab, false);
    drop(batch);
    drop(same);
    drop(lease);
    recover(&mut lab.store, &authority).unwrap();
    recovered_once(&lab, false);
}
#[tokio::test(flavor = "current_thread")]
async fn independent_code_retention_exact_h_exhaustion_remaining_and_durable_cancel() {
    for (limit, cancel) in [(1, false), (51, false), (50, true)] {
        let mut lab = fixture(limit);
        if cancel {
            lab.store
                .terminate(
                    lab.controller.flow_id(),
                    FlowStatus::Cancelled,
                    "independent cancellation",
                )
                .unwrap();
        }
        fenced(&mut lab);
        let authority = lab.controller.authority.clone();
        recover(&mut lab.store, &authority).unwrap();
        recovered_once(&lab, cancel);
        let ledger = lab.store.code_ledger(&lab.node).unwrap().unwrap();
        if !cancel && limit == 1 {
            assert!(ledger.sealed);
            assert_eq!(
                lab.store.node(&lab.node).unwrap().status,
                NodeStatus::Failed
            );
        }
        if !cancel && limit == 51 {
            assert!(!ledger.sealed);
            assert_eq!(ledger.limit_ms - ledger.spent_ms, 1);
            assert_eq!(
                lab.store.node(&lab.node).unwrap().status,
                NodeStatus::Running
            );
        }
        let after = ledger.clone();
        recover(&mut lab.store, &authority).unwrap();
        assert_eq!(lab.store.code_ledger(&lab.node).unwrap().unwrap(), after);
        assert!(!authority.live.load(Ordering::Acquire));
    }
}
