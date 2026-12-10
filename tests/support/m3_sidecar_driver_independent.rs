//! Independent stable sidecar driver ownership, no HTTP/network/native work.
//! Positive histories use real guard2 Caller/Controller/Approval APIs.
//! Active postconditions use the approved owning Q/D actor; stop-only v1 is archived.
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Controller, Credential, Integration},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
struct Lab {
    api: Integration,
    owner: String,
    credential: Credential,
    caller: Arc<Caller>,
    controller: Option<Controller>,
    path: PathBuf,
    operation: String,
    flow: String,
    revision: String,
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn fixture() -> Lab {
    let task = tempfile::Builder::new()
        .prefix("acpflow-sidecar-driver-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(task.path()).unwrap();
    let _retained = task.keep();
    eprintln!("SIDECAR_DRIVER_TASK_ROOT={}", root.display());
    let database = root.join("state.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    let backup = root.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap();
    let definition = root.join("flow.json");
    let nodes = json!([{"id":"human","type":"approval","input":{"template":"Independent sidecar approval"},"approve_edge":"yes","reject_edge":"no"}]);
    let edges = json!([{"id":"entry","from":"start","to":"human"},{"id":"yes","from":"human","to":"end"},{"id":"no","from":"human","to":"end"}]);
    std::fs::write(&definition,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"sidecar-driver","contract_version":"1"},"runtimes":{},"nodes":nodes,"edges":edges})).unwrap()).unwrap();
    let loaded = LoadedDefinition::load(&definition).unwrap();
    let mut api = Integration::open(&database).unwrap();
    let revision = api
        .register_approval_workflow("sidecar-driver", &loaded, &root)
        .unwrap();
    let (owner, credential) = api.create_principal().unwrap();
    api.allow_workflow(&owner, "sidecar-driver", &revision)
        .unwrap();
    let caller = Arc::new(api.authenticate(&owner, &credential).unwrap());
    let controller=api.start(&caller,&request(json!({"v":1,"action":"start","workflow":"sidecar-driver","revision":revision,"input":{"permit":true},"idempotencyKey":"driver-one"}))).unwrap().controller.unwrap();
    let operation = controller.operation_id().to_owned();
    let flow = controller.flow_id().to_owned();
    let path = api.store.database_path().to_owned();
    Lab {
        api,
        owner,
        credential,
        caller,
        controller: Some(controller),
        path,
        operation,
        flow,
        revision,
    }
}
fn register(lab: &mut Lab) -> Arc<Driver> {
    Driver::register(lab.controller.take().unwrap(), lab.caller.clone()).unwrap()
}
fn retained(driver: &Arc<Driver>) -> bool {
    registry()
        .lock()
        .unwrap()
        .values()
        .flatten()
        .any(|actual| Arc::ptr_eq(actual, driver))
}
fn events(lab: &Lab) -> Vec<crate::event::Event> {
    lab.api.store.events(Some(&lab.flow)).unwrap()
}
fn count(lab: &Lab, kind: &str) -> usize {
    events(lab).iter().filter(|e| e.kind == kind).count()
}
fn held(lab: &Lab) {
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &lab.operation),
        Err(crate::Error::Busy)
    ));
}

fn service(lab: &Lab, drivers: Vec<Arc<Driver>>) -> super::super::Service {
    super::super::Service {
        database: lab.path.clone(),
        worker: None,
        authority: "127.0.0.1".into(),
        clients: std::sync::Mutex::new(BTreeMap::new()),
        drivers: std::sync::Mutex::new(
            drivers
                .into_iter()
                .map(|d| (d.control.authority.operation.clone(), d))
                .collect(),
        ),
        connections: std::sync::Mutex::new(BTreeMap::new()),
    }
}
async fn paused(driver: &Arc<Driver>) {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if driver.control.engine.lock().unwrap().phase
                == crate::integration::control::DrivePhase::Paused
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn decide_and_continue(lab: &Lab, driver: &Arc<Driver>) {
    paused(driver).await;
    let requests = lab
        .api
        .approvals(&driver.caller, &driver.control.authority.operation)
        .unwrap();
    assert_eq!(requests.len(), 1);
    let decision = request(
        json!({"v":1,"action":"decide","operationId":driver.control.authority.operation,"controllerEpoch":1,
        "requestId":requests[0].request_id,"generation":requests[0].generation,"decision":"approve"}),
    );
    driver.control.decide(&driver.caller, &decision).unwrap();
    assert!(
        lab.api
            .store
            .flow_output(&driver.control.authority.flow)
            .unwrap()
            .is_none(),
        "decision is not continuation"
    );
    let continuation = request(
        json!({"v":1,"action":"continue","operationId":driver.control.authority.operation,"controllerEpoch":1}),
    );
    let (reply, answer) = tokio::sync::oneshot::channel();
    driver
        .commands
        .send(super::super::Job {
            caller: driver.caller.clone(),
            request: continuation,
            reply,
        })
        .await
        .unwrap();
    answer.await.unwrap().unwrap();
}
async fn waiting(lab: &Lab, driver: &Arc<Driver>) {
    let notice = Arc::new(tokio::sync::Notify::new());
    let signal = notice.clone();
    driver
        .launch(
            "approval_v1",
            Arc::new(move |event| {
                if event.kind == "HumanRequested" {
                    signal.notify_one();
                }
                Ok(())
            }),
            None,
        )
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(30), notice.notified())
        .await
        .unwrap();
    paused(driver).await;
    assert_eq!(
        lab.api
            .store
            .flow(&driver.control.authority.flow)
            .unwrap()
            .status,
        FlowStatus::WaitingHuman
    );
}
async fn genuinely_detached(driver: &Arc<Driver>, lab: &Lab) {
    assert!(driver.result.lock().unwrap().as_ref().unwrap().is_ok());
    {
        let body = driver.body.lock().await;
        assert!(body.task.is_none(), "actual admitted task must be joined");
        assert!(body.joined.is_some(), "phase alone is not task completion");
        assert!(body.engine.is_none());
        assert!(body.joined_owner.is_none());
    }
    let authority = &driver.control.authority;
    assert!(driver.released() && !retained(driver));
    assert!(!authority.live.load(Ordering::Acquire));
    assert!(authority.lock.lock().unwrap().is_none());
    let current = crate::integration::controller_history::read(
        &lab.api.store.connection,
        &authority.operation,
    )
    .unwrap();
    assert_eq!(
        current.phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    let history = lab.api.store.events(Some(&authority.flow)).unwrap();
    assert_eq!(
        history
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .count(),
        1
    );
    assert_eq!(
        history
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .count(),
        1
    );
    assert!(!history.iter().any(|e| matches!(
        e.kind.as_str(),
        "CancelRequested" | "NodeFailed" | "FlowFailed"
    )));
    drop(Store::maintenance_lock(&lab.path, &authority.operation).unwrap());
    drop(Store::maintenance_lock(&lab.path, &authority.flow).unwrap());
    lab.api.store.verify_chain().unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn independent_sidecar_driver_terminal_actual_join_and_detached_precede_registry_release() {
    let mut lab = fixture();
    let driver = register(&mut lab);
    assert!(retained(&driver));
    held(&lab);
    assert!(Arc::ptr_eq(&driver.caller, &lab.caller));
    driver
        .launch("approval_v1", Arc::new(|_| Ok(())), None)
        .unwrap();
    decide_and_continue(&lab, &driver).await;
    tokio::time::timeout(std::time::Duration::from_secs(30), driver.wait_stopped())
        .await
        .unwrap();
    assert!(driver.result.lock().unwrap().as_ref().unwrap().is_ok());
    {
        let body = driver.body.lock().await;
        assert!(body.task.is_none());
        assert!(matches!(body.joined, Some(DriverEnd::ManagedTerminal)));
        assert!(body.engine.is_none());
    }
    assert!(driver.released());
    assert!(!retained(&driver));
    assert_eq!(
        lab.api.store.flow(&lab.flow).unwrap().status,
        FlowStatus::Succeeded
    );
    assert_eq!(
        crate::integration::controller_history::read(&lab.api.store.connection, &lab.operation)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert_eq!(count(&lab, "IntegrationDriverDetached"), 1);
    assert_eq!(count(&lab, "NodeComplete"), 1);
    drop(Store::maintenance_lock(&lab.path, &lab.operation).unwrap());
    lab.api.store.verify_chain().unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn independent_sidecar_driver_dropped_stop_waiter_and_service_keep_real_waiting_owner() {
    let mut lab = fixture();
    let driver = register(&mut lab);
    waiting(&lab, &driver).await;
    let service = service(&lab, vec![driver.clone()]);
    let body = driver.body.lock().await;
    assert!(body.held.is_none());
    assert!(body.task.as_ref().is_some_and(|task| !task.is_finished()));
    assert!(body.engine.is_some());
    assert!(Arc::ptr_eq(&driver.caller, &lab.caller));
    held(&lab);
    // A real held async gate makes the actual transition unable to consume its
    // JoinHandle. Cancel the original 30-second waiter at a deterministic Pending.
    let mut waiter = Box::pin(service.stop_principal(None));
    assert!(matches!(
        futures_util::poll!(waiter.as_mut()),
        std::task::Poll::Pending
    ));
    drop(waiter);
    assert!(body.task.is_some());
    assert!(body.engine.is_some());
    assert!(retained(&driver));
    assert!(!driver.released());
    drop(body);
    let weak = Arc::downgrade(&driver);
    drop(service);
    drop(driver);
    let actual = weak
        .upgrade()
        .expect("service/waiter loss must not drop the actual operation entry");
    tokio::time::timeout(std::time::Duration::from_secs(30), actual.wait_stopped())
        .await
        .unwrap();
    assert!(actual.result.lock().unwrap().as_ref().unwrap().is_ok());
    {
        let body = actual.body.lock().await;
        assert!(body.task.is_none());
        assert!(matches!(body.joined, Some(DriverEnd::Interrupted)));
        assert!(body.engine.is_none());
    }
    genuinely_detached(&actual, &lab).await;
    assert!(!actual.control.authority.live.load(Ordering::Acquire));
    assert_eq!(count(&lab, "IntegrationDriverQuiescing"), 1);
    assert_eq!(count(&lab, "IntegrationDriverDetached"), 1);
    assert_eq!(count(&lab, "CancelRequested"), 0);
    assert!(lab.api.store.flow_output(&lab.flow).unwrap().is_none());
}
#[tokio::test(flavor = "current_thread")]
async fn independent_sidecar_driver_invalid_caller_and_failed_preparation_preserve_original_controller()
 {
    let mut revoked = fixture();
    let denied = register(&mut revoked);
    revoked.api.revoke_principal(&revoked.owner).unwrap();
    assert!(
        denied
            .launch("approval_v1", Arc::new(|_| Ok(())), None)
            .is_err()
    );
    {
        let body = denied.body.lock().await;
        let original = body
            .held
            .as_ref()
            .expect("refused caller consumed the only Controller");
        assert!(Arc::ptr_eq(&original.authority, &denied.control.authority));
        assert!(body.task.is_none() && body.engine.is_none());
    }
    assert!(retained(&denied));
    held(&revoked);
    assert_eq!(count(&revoked, "NodeStart"), 0);
    denied.request_stop();
    tokio::time::timeout(std::time::Duration::from_secs(30), denied.wait_stopped())
        .await
        .unwrap();
    assert!(!denied.released());
    assert!(retained(&denied));
    assert_eq!(count(&revoked, "IntegrationDriverDetached"), 0);
    let mut retry = fixture();
    let driver = register(&mut retry);
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _actual_guard = driver.control.engine.lock().unwrap();
        panic!("independent task-owned construction mutex poison");
    }));
    assert!(poisoned.is_err());
    assert!(matches!(
        driver.launch("approval_v1", Arc::new(|_| Ok(())), None),
        Err(crate::Error::Storage)
    ));
    {
        let body = driver.body.lock().await;
        assert!(body.held.is_some());
        assert!(body.task.is_none() && body.engine.is_none());
    }
    assert!(!driver.stopping.load(Ordering::Acquire));
    assert!(!driver.business_ended.load(Ordering::Acquire));
    assert!(retained(&driver));
    held(&retry);
    driver.control.engine.clear_poison();
    driver
        .launch("approval_v1", Arc::new(|_| Ok(())), None)
        .expect("successful preparation must remain retryable after fixing the actual resource");
    decide_and_continue(&retry, &driver).await;
    tokio::time::timeout(std::time::Duration::from_secs(30), driver.wait_stopped())
        .await
        .unwrap();
    assert!(driver.released());
    assert_eq!(
        retry.api.store.flow(&retry.flow).unwrap().status,
        FlowStatus::Succeeded
    );
    assert_eq!(count(&retry, "IntegrationDriverDetached"), 1);
    retry.api.store.verify_chain().unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn independent_sidecar_driver_registry_isolates_real_operations_principals_and_databases() {
    let mut a = fixture();
    let da = register(&mut a);
    waiting(&a, &da).await;
    let (principal, credential) = a.api.create_principal().unwrap();
    a.api
        .allow_workflow(&principal, "sidecar-driver", &a.revision)
        .unwrap();
    let caller = Arc::new(a.api.authenticate(&principal, &credential).unwrap());
    let controller=a.api.start(&caller,&request(json!({"v":1,"action":"start","workflow":"sidecar-driver","revision":a.revision,"input":{"permit":false},"idempotencyKey":"driver-two"}))).unwrap().controller.unwrap();
    let db = Driver::register(controller, caller.clone()).unwrap();
    waiting(&a, &db).await;
    let mut other = fixture();
    let dc = register(&mut other);
    dc.launch("approval_v1", Arc::new(|_| Ok(())), None)
        .unwrap();
    decide_and_continue(&other, &dc).await;
    tokio::time::timeout(std::time::Duration::from_secs(30), dc.wait_stopped())
        .await
        .unwrap();
    assert!(dc.released());
    let fresh = a.api.authenticate(&a.owner, &a.credential).unwrap();
    assert_ne!(fresh.session, a.caller.session);
    assert!(Arc::ptr_eq(&da.caller, &a.caller));
    assert_ne!(da.key.1, db.key.1);
    assert_ne!(da.key.0, dc.key.0);
    assert_ne!(da.caller.principal, db.caller.principal);
    let service = service(&a, vec![da.clone(), db.clone()]);
    let stopped = service.quarantine_principal(Some(&a.owner));
    assert_eq!(stopped.len(), 1);
    assert!(Arc::ptr_eq(&stopped[0], &da));
    tokio::time::timeout(std::time::Duration::from_secs(30), da.wait_stopped())
        .await
        .unwrap();
    genuinely_detached(&da, &a).await;
    assert!(!db.stopping.load(Ordering::Acquire));
    assert!(!db.released() && retained(&db));
    assert!(matches!(
        Store::maintenance_lock(&a.path, &db.control.authority.operation),
        Err(crate::Error::Busy)
    ));
    // Paused custody retains the operation lock above. A per-drive family
    // lock is not required while an Approval-only Engine waits for input.
    assert!(db.control.authority.live.load(Ordering::Acquire));
    assert!(
        db.body
            .lock()
            .await
            .task
            .as_ref()
            .is_some_and(|t| !t.is_finished())
    );
    assert!(dc.released() && !retained(&dc));
    drop(service);
    tokio::time::timeout(std::time::Duration::from_secs(30), db.wait_stopped())
        .await
        .unwrap();
    genuinely_detached(&db, &a).await;
    genuinely_detached(&da, &a).await;
    genuinely_detached(&dc, &other).await;
}
