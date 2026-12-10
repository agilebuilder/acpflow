//! Independent actual detached-owner CAS and paused actor installation.
//! No HTTP/SDK/native/model/platform recovery qualification is implied.
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Credential, Integration},
        request::Request,
    },
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};

struct Lab {
    api: Integration,
    principal: String,
    credential: Credential,
    original: Arc<Caller>,
    old: Arc<Driver>,
    old_engine: Arc<Engine>,
    path: PathBuf,
    operation: String,
    flow: String,
}
fn command(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn attach(lab: &Lab) -> Request {
    command(json!({"v":1,"action":"attach","operationId":lab.operation,"controllerEpoch":1}))
}
fn continuation(lab: &Lab, epoch: u64) -> Request {
    command(json!({"v":1,"action":"continue","operationId":lab.operation,"controllerEpoch":epoch}))
}
fn count(lab: &Lab, kind: &str) -> usize {
    lab.api
        .store
        .events(Some(&lab.flow))
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .count()
}
fn signature(lab: &Lab) -> Vec<String> {
    lab.api
        .store
        .events(Some(&lab.flow))
        .unwrap()
        .iter()
        .map(|event| crate::event::encode(event).unwrap())
        .collect()
}
fn current(lab: &Lab) -> crate::integration::controller_history::Current {
    crate::integration::controller_history::read(&lab.api.store.connection, &lab.operation).unwrap()
}
fn registered(driver: &Arc<Driver>) -> bool {
    registry()
        .lock()
        .unwrap()
        .get(&driver.key)
        .is_some_and(|entries| entries.iter().any(|entry| Arc::ptr_eq(entry, driver)))
}
fn operation_held(lab: &Lab) {
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &lab.operation),
        Err(Error::Busy)
    ));
}
async fn stopped(driver: &Arc<Driver>) {
    tokio::time::timeout(Duration::from_secs(30), driver.wait_stopped())
        .await
        .unwrap();
}
async fn detached_fixture() -> Lab {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-paused-acquisition-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("PAUSED_ACQUISITION_TASK_ROOT={}", root.display());
    let path = root.join("resume.db");
    drop(Integration::setup(Store::open(&path).unwrap()).unwrap());
    let backup = root.join("original-guard");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        crate::integration::upgrade::guard2(&path, &backup.join("before.db")).unwrap(),
        2
    );
    let source = root.join("workflow.json");
    std::fs::write(&source, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"paused-acquisition-proof","contract_version":"1"}, "runtimes":{},
        "nodes":[
            {"id":"ticket","type":"approval","input":{"template":"Approve the independent retained business ticket."},"approve_edge":"yes","reject_edge":"no"},
            {"id":"settle","type":"gate","input":{"source":"nodes.ticket.output"},"default_edge":"finish"}
        ],
        "edges":[
            {"id":"start-ticket","from":"start","to":"ticket"},
            {"id":"yes","from":"ticket","to":"settle"},
            {"id":"no","from":"ticket","to":"settle"},
            {"id":"finish","from":"settle","to":"end"}
        ]
    })).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::open(&path).unwrap();
    let revision = api
        .register_approval_workflow("paused-acquisition-proof", &definition, &root)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "paused-acquisition-proof", &revision)
        .unwrap();
    let original = Arc::new(api.authenticate(&principal, &credential).unwrap());
    let receipt = api
        .start(
            &original,
            &command(json!({
                "v":1,"action":"start","workflow":"paused-acquisition-proof","revision":revision,
                "input":{"business":"retained-ticket"},"idempotencyKey":"only-original-start"
            })),
        )
        .unwrap();
    let controller = receipt.controller.unwrap();
    let operation = controller.operation_id().to_owned();
    let flow = controller.flow_id().to_owned();
    let path = api.store.database_path().to_owned();
    let old = Driver::register(controller, original.clone()).unwrap();
    old.launch("approval_v1", Arc::new(|_| Ok(())), None)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), old.wait_ready())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        api.store.flow(&flow).unwrap().status,
        crate::state::FlowStatus::WaitingHuman
    );
    let old_engine = old.body.lock().await.engine.as_ref().unwrap().clone();
    old.begin_detach(
        &original,
        &command(json!({"v":1,"action":"detach","operationId":operation,"controllerEpoch":1})),
    )
    .await
    .unwrap();
    stopped(&old).await;
    assert!(old.released() && old.result.lock().unwrap().as_ref().unwrap().is_ok());
    assert!(!registered(&old));
    let lab = Lab {
        api,
        principal,
        credential,
        original,
        old,
        old_engine,
        path,
        operation,
        flow,
    };
    assert_eq!(current(&lab).epoch, 1);
    assert_eq!(
        current(&lab).phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert_eq!(count(&lab, "IntegrationDriverQuiescing"), 1);
    assert_eq!(count(&lab, "IntegrationDriverDetached"), 1);
    assert_eq!(count(&lab, "HumanRequested"), 1);
    assert_eq!(count(&lab, "FlowOutputsEvaluated"), 0);
    drop(Store::maintenance_lock(&lab.path, &lab.operation).unwrap());
    drop(Store::maintenance_lock(&lab.path, &lab.flow).unwrap());
    lab
}
fn fresh(lab: &mut Lab) -> Arc<Caller> {
    let caller = Arc::new(
        lab.api
            .authenticate(&lab.principal, &lab.credential)
            .unwrap(),
    );
    assert_ne!(caller.session, lab.original.session);
    caller
}
fn acquired(lab: &Lab, caller: &Arc<Caller>) -> Arc<Driver> {
    let pending = lab
        .api
        .begin_detached_acquisition(caller, &attach(lab))
        .unwrap();
    let controller = pending.confirm(caller).unwrap();
    assert_eq!(controller.epoch(), 2);
    assert_eq!(controller.operation_id(), lab.operation);
    let driver = Driver::register(controller, caller.clone()).unwrap();
    assert!(registered(&driver));
    operation_held(lab);
    driver
}
async fn install(lab: &Lab, driver: &Arc<Driver>) {
    let before = signature(lab);
    driver
        .launch_acquired("approval_v1", Arc::new(|_| Ok(())), None)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), driver.wait_ready())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        signature(lab),
        before,
        "paused installation is not an implicit drive"
    );
    assert_eq!(current(lab).epoch, 2);
    assert_eq!(
        current(lab).phase,
        crate::integration::facade::ControllerPhase::Active
    );
    assert!(registered(driver) && !driver.released());
    operation_held(lab);
    let body = driver.body.lock().await;
    assert!(body.managed && body.held.is_none() && body.engine.is_some() && body.task.is_some());
    assert!(body.joined_owner.is_none() && !driver.stopping.load(Ordering::Acquire));
    assert!(!Arc::ptr_eq(body.engine.as_ref().unwrap(), &lab.old_engine));
    assert!(!Arc::ptr_eq(
        &driver.control.authority,
        &lab.old.control.authority
    ));
    assert_eq!(
        driver.control.engine.lock().unwrap().phase,
        crate::integration::control::DrivePhase::Paused
    );
    assert!(driver.control.authority.live.load(Ordering::Acquire));
    // A paused owner must retain its operation lock. No per-drive family-lock
    // Busy assertion is made here: paused installation is not an active drive.
}
fn decision(lab: &Lab, caller: &Caller, epoch: u64) -> Request {
    let views = lab.api.approvals(caller, &lab.operation).unwrap();
    assert_eq!(views.len(), 1);
    let view = &views[0];
    assert_eq!(view.status, "pending");
    command(
        json!({"v":1,"action":"decide","operationId":lab.operation,"controllerEpoch":epoch,
        "requestId":view.request_id,"generation":view.generation,"decision":"approve"}),
    )
}
async fn send_continue(driver: &Arc<Driver>, request: Request) -> Result<()> {
    let (reply, receive) = oneshot::channel();
    driver
        .commands
        .send(Job {
            caller: driver.caller.clone(),
            request,
            reply,
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), receive)
        .await
        .unwrap()
        .unwrap()
}
async fn finished(lab: &Lab, driver: &Arc<Driver>, successful: bool) {
    stopped(driver).await;
    assert!(driver.released() && !registered(driver));
    assert!(driver.result.lock().unwrap().as_ref().unwrap().is_ok());
    assert_eq!(current(lab).epoch, 2);
    assert_eq!(
        current(lab).phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert_eq!(count(lab, "IntegrationDriverAttached"), 1);
    assert_eq!(count(lab, "IntegrationDriverDetached"), 2);
    assert_eq!(count(lab, "IntegrationDriverQuiescing"), 2);
    assert_eq!(count(lab, "HumanRequested"), 1);
    assert_eq!(count(lab, "FlowOutputsEvaluated"), usize::from(successful));
    assert_eq!(
        lab.api.store.flow(&lab.flow).unwrap().status,
        if successful {
            crate::state::FlowStatus::Succeeded
        } else {
            crate::state::FlowStatus::WaitingHuman
        }
    );
    assert_eq!(count(lab, "CancelRequested"), 0);
    assert_eq!(count(lab, "FlowCancelled"), 0);
    assert_eq!(count(lab, "FlowFailed"), 0);
    assert_eq!(count(lab, "NodeFailed"), 0);
    let body = driver.body.lock().await;
    assert!(body.task.is_none() && body.engine.is_none() && body.joined_owner.is_none());
    assert!(!body.detach.has_q_lease());
    drop(body);
    drop(Store::maintenance_lock(&lab.path, &lab.operation).unwrap());
    drop(Store::maintenance_lock(&lab.path, &lab.flow).unwrap());
    lab.api.store.verify_chain().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn independent_paused_acquisition_install_and_decision_never_drive_implicitly() {
    let mut lab = detached_fixture().await;
    let caller = fresh(&mut lab);
    let driver = acquired(&lab, &caller);
    install(&lab, &driver).await;
    assert_eq!(count(&lab, "HumanInput"), 0);
    let starts = count(&lab, "NodeStart");
    let completes = count(&lab, "NodeComplete");
    driver
        .control
        .decide(&caller, &decision(&lab, &caller, 2))
        .unwrap();
    assert_eq!(count(&lab, "HumanInput"), 1);
    assert_eq!(count(&lab, "NodeStart"), starts);
    assert_eq!(count(&lab, "NodeComplete"), completes);
    assert_eq!(count(&lab, "FlowOutputsEvaluated"), 0);
    assert_eq!(
        driver.control.engine.lock().unwrap().phase,
        crate::integration::control::DrivePhase::Paused
    );
    operation_held(&lab);
    send_continue(&driver, continuation(&lab, 2)).await.unwrap();
    finished(&lab, &driver, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_paused_acquisition_old_owner_and_epoch_refuse_without_mutation() {
    let mut lab = detached_fixture().await;
    let caller = fresh(&mut lab);
    let driver = acquired(&lab, &caller);
    install(&lab, &driver).await;
    let before = signature(&lab);
    assert!(send_continue(&driver, continuation(&lab, 1)).await.is_err());
    assert!(
        lab.old
            .control
            .decide(&lab.original, &decision(&lab, &lab.original, 1))
            .is_err()
    );
    assert!(
        driver
            .control
            .decide(&lab.original, &decision(&lab, &lab.original, 2))
            .is_err()
    );
    assert!(
        driver
            .control
            .decide(&caller, &decision(&lab, &caller, 1))
            .is_err()
    );
    assert_eq!(signature(&lab), before);
    assert!(driver.control.authority.live.load(Ordering::Acquire));
    assert_eq!(current(&lab).epoch, 2);
    driver
        .control
        .decide(&caller, &decision(&lab, &caller, 2))
        .unwrap();
    send_continue(&driver, continuation(&lab, 2)).await.unwrap();
    finished(&lab, &driver, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_paused_acquisition_rejected_profile_and_failed_preparation_keep_controller() {
    let mut lab = detached_fixture().await;
    let caller = fresh(&mut lab);
    let driver = acquired(&lab, &caller);
    let before = signature(&lab);
    for profile in ["read_only_v1", "permission_v1", "interactive_v1"] {
        assert!(
            driver
                .launch_acquired(profile, Arc::new(|_| Ok(())), None)
                .is_err()
        );
        assert_eq!(signature(&lab), before);
        let body = driver.body.lock().await;
        assert!(Arc::ptr_eq(
            &body.held.as_ref().unwrap().authority,
            &driver.control.authority
        ));
        assert!(body.engine.is_none() && body.task.is_none());
    }
    assert!(
        driver
            .launch("approval_v1", Arc::new(|_| Ok(())), None)
            .is_err()
    );
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _binding = driver.control.engine.lock().unwrap();
        panic!("independent acquired preparation binding poison");
    }));
    assert!(poisoned.is_err());
    assert!(matches!(
        driver.launch_acquired("approval_v1", Arc::new(|_| Ok(())), None),
        Err(Error::Storage)
    ));
    {
        let body = driver.body.lock().await;
        assert!(body.held.is_some() && body.engine.is_none() && body.task.is_none());
        assert!(Arc::ptr_eq(
            &body.held.as_ref().unwrap().authority,
            &driver.control.authority
        ));
    }
    assert_eq!(signature(&lab), before);
    operation_held(&lab);
    assert!(driver.control.authority.live.load(Ordering::Acquire));
    driver.control.engine.clear_poison();
    install(&lab, &driver).await;
    driver.request_stop();
    finished(&lab, &driver, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_paused_acquisition_unknown_cas_resumes_same_pending_once() {
    use crate::integration::cleanup::acquisition::{TestFault, set_test_fault};
    let mut lab = detached_fixture().await;
    let caller = fresh(&mut lab);
    let request = attach(&lab);
    let pending = lab
        .api
        .begin_detached_acquisition(&caller, &request)
        .unwrap();
    let retained = Arc::downgrade(pending.pending_for_test());
    set_test_fault(TestFault::BlockConfirmation);
    assert!(matches!(pending.confirm(&caller), Err(Error::Busy)));
    assert_eq!(current(&lab).epoch, 2);
    assert_eq!(
        current(&lab).phase,
        crate::integration::facade::ControllerPhase::Active
    );
    assert_eq!(count(&lab, "IntegrationDriverAttached"), 1);
    operation_held(&lab);
    assert!(
        matches!(
            Store::maintenance_lock(&lab.path, &lab.flow),
            Err(Error::Busy)
        ),
        "uncertain CAS retains its actual pending family locks"
    );
    drop(pending);
    assert!(
        retained.strong_count() > 0,
        "the positive pending registry, not this lost handle, retains uncertain acquisition"
    );
    assert!(
        lab.api
            .begin_detached_acquisition(&lab.original, &request)
            .is_err()
    );
    let resumed = lab
        .api
        .begin_detached_acquisition(&caller, &request)
        .unwrap();
    assert!(std::sync::Weak::ptr_eq(
        &retained,
        &Arc::downgrade(resumed.pending_for_test())
    ));
    let controller = resumed.confirm(&caller).unwrap();
    assert_eq!(controller.epoch(), 2);
    assert!(
        resumed.confirm(&caller).is_err(),
        "one pending attempt cannot deliver two live owners"
    );
    assert_eq!(count(&lab, "IntegrationDriverAttached"), 1);
    let driver = Driver::register(controller, caller.clone()).unwrap();
    install(&lab, &driver).await;
    driver
        .control
        .decide(&caller, &decision(&lab, &caller, 2))
        .unwrap();
    send_continue(&driver, continuation(&lab, 2)).await.unwrap();
    finished(&lab, &driver, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_paused_acquisition_pending_human_wait_rejects_early_continue() {
    let mut lab = detached_fixture().await;
    let caller = fresh(&mut lab);
    let driver = acquired(&lab, &caller);
    install(&lab, &driver).await;
    let before = signature(&lab);
    assert!(matches!(
        send_continue(&driver, continuation(&lab, 2)).await,
        Err(Error::AwaitingHuman)
    ));
    assert_eq!(signature(&lab), before);
    assert_eq!(count(&lab, "HumanRequested"), 1);
    assert_eq!(count(&lab, "HumanInput"), 0);
    assert!(driver.control.authority.live.load(Ordering::Acquire));
    assert!(registered(&driver) && !driver.stopping.load(Ordering::Acquire));
    operation_held(&lab);
    driver
        .control
        .decide(&caller, &decision(&lab, &caller, 2))
        .unwrap();
    send_continue(&driver, continuation(&lab, 2)).await.unwrap();
    finished(&lab, &driver, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_paused_acquisition_cas_rollback_requires_explicit_new_attempt() {
    use crate::integration::cleanup::acquisition::{TestFault, set_test_fault};
    let mut lab = detached_fixture().await;
    let caller = fresh(&mut lab);
    let pending = lab
        .api
        .begin_detached_acquisition(&caller, &attach(&lab))
        .unwrap();
    let before = signature(&lab);
    set_test_fault(TestFault::AbortBeforeCommit);
    assert!(matches!(pending.confirm(&caller), Err(Error::Storage)));
    assert_eq!(signature(&lab), before);
    assert_eq!(current(&lab).epoch, 1);
    assert_eq!(
        current(&lab).phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    operation_held(&lab);
    assert!(
        matches!(pending.confirm(&caller), Err(Error::Busy)),
        "proven rollback reconciliation is not a hidden second CAS"
    );
    assert_eq!(signature(&lab), before);
    assert_eq!(count(&lab, "IntegrationDriverAttached"), 0);
    let controller = pending.confirm(&caller).unwrap();
    assert_eq!(controller.epoch(), 2);
    assert_eq!(count(&lab, "IntegrationDriverAttached"), 1);
    assert!(pending.confirm(&caller).is_err());
    let driver = Driver::register(controller, caller.clone()).unwrap();
    install(&lab, &driver).await;
    driver.request_stop();
    finished(&lab, &driver, false).await;
}
