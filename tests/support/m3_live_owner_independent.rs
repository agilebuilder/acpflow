//! Independently authored live Approval/Gate owner evidence, private component.
//! No HTTP, Code, Agent, model, native or platform recovery claim.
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
    caller: Arc<Caller>,
    credential: Credential,
    driver: Arc<Driver>,
    path: PathBuf,
    operation: String,
    flow: String,
    revision: String,
}
fn command(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn fixture() -> Lab {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-live-owner-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("LIVE_OWNER_TASK_ROOT={}", root.display());
    let path = root.join("owner.db");
    drop(Integration::setup(Store::open(&path).unwrap()).unwrap());
    let backup = root.join("upgrade-original");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        crate::integration::upgrade::guard2(&path, &backup.join("state.db")).unwrap(),
        2
    );
    let definition = root.join("workflow.json");
    std::fs::write(&definition,serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"live-owner-proof","contract_version":"1"},"runtimes":{},
        "nodes":[
            {"id":"human","type":"approval","input":{"template":"Review this independent business action."},"approve_edge":"grant","reject_edge":"deny"},
            {"id":"release_gate","type":"gate","input":{"source":"nodes.human.output"},"default_edge":"complete"}
        ],
        "edges":[
            {"id":"enter","from":"start","to":"human"},
            {"id":"grant","from":"human","to":"release_gate"},
            {"id":"deny","from":"human","to":"release_gate"},
            {"id":"complete","from":"release_gate","to":"end"}
        ]
    })).unwrap()).unwrap();
    let loaded = LoadedDefinition::load(&definition).unwrap();
    let mut api = Integration::open(&path).unwrap();
    let revision = api
        .register_approval_workflow("live-owner-proof", &loaded, &root)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "live-owner-proof", &revision)
        .unwrap();
    let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
    let receipt = api.start(&caller,&command(json!({"v":1,"action":"start","workflow":"live-owner-proof","revision":revision,"input":{"business":"owner-proof"},"idempotencyKey":"one-independent-live-owner"}))).unwrap();
    let controller = receipt.controller.unwrap();
    let operation = controller.operation_id().to_owned();
    let flow = controller.flow_id().to_owned();
    let path = api.store.database_path().to_owned();
    let driver = Driver::register(controller, caller.clone()).unwrap();
    Lab {
        api,
        caller,
        credential,
        driver,
        path,
        operation,
        flow,
        revision,
    }
}
fn detach(lab: &Lab) -> Request {
    command(json!({"v":1,"action":"detach","operationId":lab.operation,"controllerEpoch":1}))
}
fn event_count(lab: &Lab, kind: &str) -> usize {
    lab.api
        .store
        .events(Some(&lab.flow))
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .count()
}
fn phase(lab: &Lab) -> crate::integration::facade::ControllerPhase {
    crate::integration::controller_history::read(&lab.api.store.connection, &lab.operation)
        .unwrap()
        .phase
}
fn registered(lab: &Lab) -> bool {
    registry()
        .lock()
        .unwrap()
        .get(&lab.driver.key)
        .is_some_and(|entries| entries.iter().any(|entry| Arc::ptr_eq(entry, &lab.driver)))
}
fn held_operation(lab: &Lab) {
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &lab.operation),
        Err(crate::Error::Busy)
    ));
}
fn held_family(lab: &Lab) {
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &lab.flow),
        Err(crate::Error::Busy)
    ));
}
fn released_locks(lab: &Lab) {
    drop(Store::maintenance_lock(&lab.path, &lab.operation).unwrap());
    drop(Store::maintenance_lock(&lab.path, &lab.flow).unwrap());
}
async fn stopped(lab: &Lab) {
    tokio::time::timeout(Duration::from_secs(30), lab.driver.wait_stopped())
        .await
        .unwrap();
}
fn no_business_cancellation(lab: &Lab) {
    assert_eq!(event_count(lab, "CancelRequested"), 0);
    assert_eq!(event_count(lab, "FlowCancelled"), 0);
    assert_eq!(event_count(lab, "FlowFailed"), 0);
    assert_eq!(event_count(lab, "NodeFailed"), 0);
}

async fn live(lab: &Lab) {
    lab.driver
        .launch("approval_v1", Arc::new(|_| Ok(())), None)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), lab.driver.wait_ready())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        lab.api.store.flow(&lab.flow).unwrap().status,
        crate::state::FlowStatus::WaitingHuman
    );
    assert!(lab.driver.ready.load(Ordering::Acquire));
    let body = lab.driver.body.lock().await;
    assert!(body.managed && body.engine.is_some() && body.task.is_some());
    assert!(body.held.is_none() && body.joined_owner.is_none());
    assert!(
        !body
            .detach
            .responsible(&lab.driver.identity, &lab.driver.control.authority)
    );
}
fn transitions(lab: &Lab) -> usize {
    let state = lab.driver.transitions.lock().unwrap();
    assert!(
        !state.pending && !state.running,
        "observed transition is idle, not merely a phase projection"
    );
    state.completed
}
async fn complete(lab: &Lab, public_acceptance: bool) {
    stopped(lab).await;
    assert!(lab.driver.result.lock().unwrap().as_ref().unwrap().is_ok());
    assert_eq!(
        phase(lab),
        crate::integration::facade::ControllerPhase::Detached
    );
    assert_eq!(event_count(lab, "IntegrationDriverQuiescing"), 1);
    assert_eq!(event_count(lab, "IntegrationDriverDetached"), 1);
    assert!(lab.driver.released() && !registered(lab));
    assert!(!lab.driver.control.authority.live.load(Ordering::Acquire));
    assert!(lab.driver.control.authority.lock.lock().unwrap().is_none());
    let body = lab.driver.body.lock().await;
    assert!(body.task.is_none() && body.joined.is_some());
    assert!(body.engine.is_none() && body.held.is_none() && body.joined_owner.is_none());
    assert!(
        !body.detach.has_q_lease(),
        "no leftover actor lease may block an acquired owner"
    );
    assert_eq!(
        body.detach
            .accepted(&lab.driver.identity, &lab.driver.control.authority),
        public_acceptance
    );
    drop(body);
    released_locks(lab);
    no_business_cancellation(lab);
}
fn service(lab: &Lab) -> super::super::Service {
    super::super::Service {
        database: lab.path.clone(),
        worker: None,
        authority: "127.0.0.1".into(),
        clients: Mutex::default(),
        drivers: Mutex::new(BTreeMap::from([(
            lab.operation.clone(),
            lab.driver.clone(),
        )])),
        connections: Mutex::default(),
    }
}
fn drop_waiter_before_worker_poll(lab: &Lab) {
    // current_thread: begin_detach returned without another await, so the
    // queued transition cannot have run before this genuine waiter is polled.
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    assert!(!lab.driver.finished.load(Ordering::Acquire));
    let mut waiter = Box::pin(lab.driver.wait_stopped());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(waiter.as_mut().poll(&mut context), Poll::Pending));
    drop(waiter);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_live_owner_accepted_real_join_and_d_release_only_completed_resources() {
    let lab = fixture();
    live(&lab).await;
    held_operation(&lab);
    let initial = lab.api.store.flow(&lab.flow).unwrap().status;
    lab.driver
        .begin_detach(&lab.caller, &detach(&lab))
        .await
        .unwrap();
    assert!(!lab.driver.control.authority.live.load(Ordering::Acquire));
    complete(&lab, true).await;
    assert_eq!(lab.api.store.flow(&lab.flow).unwrap().status, initial);
    assert_eq!(transitions(&lab), 1);
    let before = lab.api.store.events(Some(&lab.flow)).unwrap().len();
    assert!(
        lab.driver
            .begin_detach(&lab.caller, &detach(&lab))
            .await
            .is_err()
    );
    assert_eq!(lab.api.store.events(Some(&lab.flow)).unwrap().len(), before);
    assert_eq!(transitions(&lab), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_live_owner_accepted_cleanup_outlives_waiter_and_service() {
    let waiter = fixture();
    live(&waiter).await;
    waiter
        .driver
        .begin_detach(&waiter.caller, &detach(&waiter))
        .await
        .unwrap();
    drop_waiter_before_worker_poll(&waiter);
    assert!(registered(&waiter));
    held_operation(&waiter);
    complete(&waiter, true).await;
    assert_eq!(transitions(&waiter), 1);
    let owner = fixture();
    live(&owner).await;
    let service = service(&owner);
    owner
        .driver
        .begin_detach(&owner.caller, &detach(&owner))
        .await
        .unwrap();
    drop_waiter_before_worker_poll(&owner);
    drop(service);
    assert!(registered(&owner));
    held_operation(&owner);
    complete(&owner, true).await;
    assert_eq!(
        transitions(&owner),
        1,
        "service loss must not manufacture another attempt"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn independent_live_owner_trusted_stop_and_natural_terminal_keep_distinct_origin() {
    let transport = fixture();
    live(&transport).await;
    transport.driver.request_stop();
    complete(&transport, false).await;
    assert_eq!(
        transport.api.store.flow(&transport.flow).unwrap().status,
        crate::state::FlowStatus::WaitingHuman
    );
    assert_eq!(transitions(&transport), 1);
    let terminal = fixture();
    live(&terminal).await;
    let request = terminal
        .api
        .approvals(&terminal.caller, &terminal.operation)
        .unwrap()
        .pop()
        .unwrap();
    terminal
        .driver
        .control
        .decide(
            &terminal.caller,
            &command(json!({
                "v":1,"action":"decide","operationId":terminal.operation,"controllerEpoch":1,
                "requestId":request.request_id,"generation":request.generation,"decision":"approve"
            })),
        )
        .unwrap();
    let (reply, receive) = oneshot::channel();
    terminal.driver.commands.send(Job { caller: terminal.caller.clone(), request:command(json!({"v":1,"action":"continue","operationId":terminal.operation,"controllerEpoch":1})),reply }).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), receive)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    complete(&terminal, false).await;
    assert_eq!(
        terminal.api.store.flow(&terminal.flow).unwrap().status,
        crate::state::FlowStatus::Succeeded
    );
    assert_eq!(event_count(&terminal, "FlowOutputsEvaluated"), 1);
    assert_eq!(transitions(&terminal), 1);

    // Force the exact natural-end/first-trusted-stop ordering. This is an
    // actual worker blocked on its real Body, not a simulated running flag.
    let queued = fixture();
    live(&queued).await;
    let body = queued.driver.body.lock().await;
    let approval = queued
        .api
        .approvals(&queued.caller, &queued.operation)
        .unwrap()
        .pop()
        .unwrap();
    queued.driver.control.decide(&queued.caller, &command(json!({
        "v":1,"action":"decide","operationId":queued.operation,"controllerEpoch":1,
        "requestId":approval.request_id,"generation":approval.generation,"decision":"approve"
    }))).unwrap();
    let (reply, receive) = oneshot::channel();
    queued.driver.commands.send(Job { caller: queued.caller.clone(), request:command(json!({"v":1,"action":"continue","operationId":queued.operation,"controllerEpoch":1})),reply }).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        queued.driver.wait_transition_running(),
    )
    .await
    .unwrap();
    assert!(queued.driver.business_ended.load(Ordering::Acquire));
    assert!(!queued.driver.stopping.load(Ordering::Acquire));
    assert_eq!(event_count(&queued, "FlowOutputsEvaluated"), 1);
    queued.driver.faults.lock().unwrap().q =
        Some(crate::integration::cleanup::authorized_detach::QuiescingFault::AbortBeforeCommit);
    queued.driver.request_stop();
    {
        let state = queued.driver.transitions.lock().unwrap();
        assert!(
            state.running && !state.pending,
            "first trusted stop must not enqueue a second mutation behind an already running transition"
        );
    }
    drop(body);
    stopped(&queued).await;
    assert!(
        matches!(
            tokio::time::timeout(Duration::from_secs(30), receive)
                .await
                .unwrap()
                .unwrap(),
            Err(Error::Busy)
        ),
        "terminal business ACK must not report success before genuine D"
    );
    assert_eq!(transitions(&queued), 1);
    assert!(!queued.driver.released() && registered(&queued));
    held_operation(&queued);
    held_family(&queued);
    assert_eq!(
        phase(&queued),
        crate::integration::facade::ControllerPhase::Active
    );
    assert_eq!(event_count(&queued, "IntegrationDriverQuiescing"), 0);
    assert_eq!(event_count(&queued, "IntegrationDriverDetached"), 0);
    queued
        .driver
        .begin_detach(&queued.caller, &detach(&queued))
        .await
        .unwrap();
    stopped(&queued).await;
    assert_eq!(transitions(&queued), 2);
    assert!(!queued.driver.released());
    assert_eq!(event_count(&queued, "IntegrationDriverQuiescing"), 0);
    assert_eq!(event_count(&queued, "IntegrationDriverDetached"), 0);
    queued
        .driver
        .begin_detach(&queued.caller, &detach(&queued))
        .await
        .unwrap();
    complete(&queued, false).await;
    assert_eq!(transitions(&queued), 3);
    assert_eq!(
        queued.api.store.flow(&queued.flow).unwrap().status,
        crate::state::FlowStatus::Succeeded
    );
}

#[tokio::test(flavor = "current_thread")]
async fn independent_live_owner_q_and_d_uncertainty_need_explicit_original_attempt_resumption() {
    use crate::integration::cleanup::{DetachCommitFault, authorized_detach::QuiescingFault};
    for mode in ["q_rollback", "q_unknown", "d_rollback", "d_unknown"] {
        let lab = fixture();
        live(&lab).await;
        match mode {
            "q_rollback" => {
                lab.driver.faults.lock().unwrap().q = Some(QuiescingFault::AbortBeforeCommit)
            }
            "q_unknown" => {
                lab.driver.faults.lock().unwrap().q = Some(QuiescingFault::BlockConfirmation)
            }
            "d_rollback" => {
                lab.driver.faults.lock().unwrap().d = Some(DetachCommitFault::AbortBeforeCommit)
            }
            "d_unknown" => {
                lab.driver.faults.lock().unwrap().d = Some(DetachCommitFault::BlockConfirmation)
            }
            _ => unreachable!(),
        }
        lab.driver
            .begin_detach(&lab.caller, &detach(&lab))
            .await
            .unwrap();
        stopped(&lab).await;
        assert!(lab.driver.result.lock().unwrap().as_ref().unwrap().is_err());
        assert!(!lab.driver.released() && registered(&lab));
        assert_eq!(transitions(&lab), 1);
        held_operation(&lab);
        held_family(&lab);
        let original_store = {
            let body = lab.driver.body.lock().await;
            assert!(body.task.is_none() && body.joined_owner.is_some() && body.engine.is_some());
            assert!(body.detach.has_q_lease());
            body.detach.original_store().unwrap() as *const Store
        };
        let expected = match mode {
            "q_rollback" => crate::integration::facade::ControllerPhase::Active,
            "q_unknown" | "d_rollback" => crate::integration::facade::ControllerPhase::Quiescing,
            "d_unknown" => crate::integration::facade::ControllerPhase::Detached,
            _ => unreachable!(),
        };
        assert_eq!(
            phase(&lab),
            expected,
            "phase projection is not resource-release authority"
        );
        let q_count = event_count(&lab, "IntegrationDriverQuiescing");
        let d_count = event_count(&lab, "IntegrationDriverDetached");
        for _ in 0..3 {
            lab.driver.request_stop();
        }
        assert_eq!(
            transitions(&lab),
            1,
            "polling and abort EndSignal cannot silently retry"
        );
        assert_eq!(event_count(&lab, "IntegrationDriverQuiescing"), q_count);
        assert_eq!(event_count(&lab, "IntegrationDriverDetached"), d_count);
        lab.driver
            .begin_detach(&lab.caller, &detach(&lab))
            .await
            .unwrap();
        stopped(&lab).await;
        if matches!(mode, "q_rollback" | "d_rollback") {
            assert!(lab.driver.result.lock().unwrap().as_ref().unwrap().is_err());
            assert_eq!(transitions(&lab), 2);
            assert!(!lab.driver.released());
            held_operation(&lab);
            held_family(&lab);
            let body = lab.driver.body.lock().await;
            assert!(std::ptr::eq(
                original_store,
                body.detach.original_store().unwrap()
            ));
            drop(body);
            assert_eq!(event_count(&lab, "IntegrationDriverQuiescing"), q_count);
            assert_eq!(event_count(&lab, "IntegrationDriverDetached"), d_count);
            lab.driver
                .begin_detach(&lab.caller, &detach(&lab))
                .await
                .unwrap();
        }
        complete(&lab, true).await;
        assert_eq!(
            transitions(&lab),
            if matches!(mode, "q_rollback" | "d_rollback") {
                3
            } else {
                2
            }
        );
        assert_eq!(
            lab.api.store.flow(&lab.flow).unwrap().status,
            crate::state::FlowStatus::WaitingHuman
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn independent_live_owner_refusals_and_unstarted_controller_do_not_fabricate_completion() {
    let mut lab = fixture();
    live(&lab).await;
    let other_session = lab
        .api
        .authenticate(&lab.caller.principal, &lab.credential)
        .unwrap();
    let (other_principal, credential) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&other_principal, "live-owner-proof", &lab.revision)
        .unwrap();
    let other_caller = lab.api.authenticate(&other_principal, &credential).unwrap();
    let initial = lab.api.store.events(Some(&lab.flow)).unwrap().len();
    for caller in [&other_session, &other_caller] {
        assert!(
            lab.driver
                .begin_detach(caller, &detach(&lab))
                .await
                .is_err()
        );
        assert!(lab.driver.control.authority.live.load(Ordering::Acquire));
        assert!(registered(&lab));
        held_operation(&lab);
        assert_eq!(
            lab.api.store.events(Some(&lab.flow)).unwrap().len(),
            initial
        );
    }
    for request in [
        command(json!({"v":1,"action":"detach","operationId":lab.operation,"controllerEpoch":2})),
        command(
            json!({"v":1,"action":"detach","operationId":"op_00000000000000000000000000000000","controllerEpoch":1}),
        ),
    ] {
        assert!(
            lab.driver
                .begin_detach(&lab.caller, &request)
                .await
                .is_err()
        );
        assert!(lab.driver.control.authority.live.load(Ordering::Acquire));
        assert_eq!(
            lab.api.store.events(Some(&lab.flow)).unwrap().len(),
            initial
        );
    }
    lab.api.revoke_principal(&lab.caller.principal).unwrap();
    assert!(
        lab.driver
            .begin_detach(&lab.caller, &detach(&lab))
            .await
            .is_err()
    );
    assert!(lab.driver.control.authority.live.load(Ordering::Acquire));
    assert_eq!(
        lab.api.store.events(Some(&lab.flow)).unwrap().len(),
        initial
    );
    lab.driver.request_stop();
    complete(&lab, false).await;
    assert!(lab.api.inspect(&lab.caller, &lab.operation).is_err());
    let unstarted = fixture();
    assert!(matches!(
        unstarted
            .driver
            .begin_detach(&unstarted.caller, &detach(&unstarted))
            .await,
        Err(Error::Busy)
    ));
    assert!(
        unstarted
            .driver
            .control
            .authority
            .live
            .load(Ordering::Acquire)
    );
    unstarted.driver.request_stop();
    stopped(&unstarted).await;
    assert!(!unstarted.driver.released() && registered(&unstarted));
    held_operation(&unstarted);
    let body = unstarted.driver.body.lock().await;
    assert!(
        body.held.is_some()
            && body.engine.is_none()
            && body.task.is_none()
            && body.joined_owner.is_none()
    );
    assert!(!body.detach.accepted(
        &unstarted.driver.identity,
        &unstarted.driver.control.authority
    ));
    assert_eq!(event_count(&unstarted, "IntegrationDriverDetached"), 0);
    no_business_cancellation(&unstarted);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_live_owner_callback_fence_and_busy_q_preserve_real_join_and_retry() {
    use crate::integration::cleanup::authorized_detach::after_accept;
    let gate = fixture();
    live(&gate).await;
    let control = gate.driver.control.clone();
    let observed = Arc::new(AtomicBool::new(false));
    let marker = observed.clone();
    after_accept(move || {
        assert!(control.authority.live.load(Ordering::Acquire));
        assert!(matches!(
            control.authority.callback_gate.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        let store = control.store().unwrap();
        assert_eq!(
            store
                .connection
                .execute(
                    "UPDATE flow_instances SET status=status WHERE id=?1",
                    [&control.authority.flow]
                )
                .unwrap(),
            1
        );
        marker.store(true, Ordering::Release);
    });
    gate.driver
        .begin_detach(&gate.caller, &detach(&gate))
        .await
        .unwrap();
    assert!(observed.load(Ordering::Acquire));
    let store = gate.driver.control.store().unwrap();
    assert!(
        store
            .connection
            .execute(
                "UPDATE flow_instances SET status=status WHERE id=?1",
                [&gate.flow]
            )
            .is_err()
    );
    complete(&gate, true).await;
    let busy = fixture();
    live(&busy).await;
    let family = Store::maintenance_lock(&busy.path, &busy.flow).unwrap();
    busy.driver
        .begin_detach(&busy.caller, &detach(&busy))
        .await
        .unwrap();
    stopped(&busy).await;
    assert!(!busy.driver.released() && registered(&busy));
    held_operation(&busy);
    let body = busy.driver.body.lock().await;
    assert!(
        body.task.is_none() && body.joined_owner.is_some() && body.engine.is_some(),
        "Q Busy must not exit before genuine task join"
    );
    assert!(!body.detach.has_q_attempt() && !body.detach.has_q_lease());
    drop(body);
    assert_eq!(
        phase(&busy),
        crate::integration::facade::ControllerPhase::Active
    );
    assert_eq!(event_count(&busy, "IntegrationDriverQuiescing"), 0);
    assert_eq!(event_count(&busy, "IntegrationDriverDetached"), 0);
    assert_eq!(transitions(&busy), 1);
    drop(family);
    busy.driver
        .begin_detach(&busy.caller, &detach(&busy))
        .await
        .unwrap();
    complete(&busy, true).await;
    assert_eq!(transitions(&busy), 2);
}
