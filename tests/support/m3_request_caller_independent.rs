//! Independent actual request-caller queue checks; no HTTP/native/Code work.
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{facade::Integration, request::Request},
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};

struct Lab {
    api: Integration,
    service: super::super::Service,
    headers: axum::http::HeaderMap,
    caller: Arc<Caller>,
    driver: Arc<Driver>,
    path: PathBuf,
}
fn parse(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn service(path: &Path) -> super::super::Service {
    super::super::Service {
        database: path.to_owned(),
        worker: None,
        authority: "127.0.0.1".into(),
        clients: Mutex::new(BTreeMap::new()),
        drivers: Mutex::new(BTreeMap::new()),
        connections: Mutex::new(BTreeMap::new()),
    }
}
fn fixture() -> Lab {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-request-caller-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("REQUEST_CALLER_TASK_ROOT={}", root.display());
    let database = root.join("engine.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    let backup = root.join("backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap();
    let definition = root.join("approval.json");
    std::fs::write(&definition, serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"request-caller","contract_version":"1"},
        "runtimes":{},"nodes":[{"id":"review","type":"approval",
        "input":{"template":"Caller-bound independent review"},"approve_edge":"yes","reject_edge":"no"}],
        "edges":[{"id":"entry","from":"start","to":"review"},
        {"id":"yes","from":"review","to":"end"},{"id":"no","from":"review","to":"end"}]
    })).unwrap()).unwrap();
    let loaded = LoadedDefinition::load(&definition).unwrap();
    let mut api = Integration::open(&database).unwrap();
    let revision = api
        .register_approval_workflow("request-caller", &loaded, &root)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "request-caller", &revision)
        .unwrap();
    let token: String = credential
        .expose_for_protected_storage()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {principal}:{token}").parse().unwrap(),
    );
    let service = service(&database);
    let caller = service.caller(&headers).unwrap().caller.clone();
    let controller = api
        .start(
            &caller,
            &parse(json!({"v":1,"action":"start",
        "workflow":"request-caller","revision":revision,"input":{},"idempotencyKey":"actual-one"})),
        )
        .unwrap()
        .controller
        .unwrap();
    let path = api.store.database_path().to_owned();
    let driver = Driver::register(controller, caller.clone()).unwrap();
    Lab {
        api,
        service,
        headers,
        caller,
        driver,
        path,
    }
}
fn command(lab: &Lab, action: &str) -> Request {
    parse(
        json!({"v":1,"action":action,"operationId":lab.driver.control.authority.operation,
        "controllerEpoch":lab.driver.control.authority.epoch}),
    )
}
fn history(lab: &Lab) -> Vec<u8> {
    serde_json::to_vec(
        &lab.api
            .store
            .events(Some(&lab.driver.control.authority.flow))
            .unwrap(),
    )
    .unwrap()
}
fn retained(driver: &Arc<Driver>) -> bool {
    registry()
        .lock()
        .unwrap()
        .values()
        .flatten()
        .any(|a| Arc::ptr_eq(a, driver))
}
async fn paused(lab: &Lab) {
    lab.driver
        .launch("approval_v1", Arc::new(|_| Ok(())), None)
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if lab.driver.ready.load(Ordering::Acquire)
                && lab.driver.control.engine.lock().unwrap().phase
                    == crate::integration::control::DrivePhase::Paused
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        lab.api
            .store
            .flow(&lab.driver.control.authority.flow)
            .unwrap()
            .status,
        FlowStatus::WaitingHuman
    );
}
fn still_owned(lab: &Lab) {
    assert!(lab.driver.control.authority.live.load(Ordering::Acquire));
    assert!(!lab.driver.stopping.load(Ordering::Acquire));
    assert!(!lab.driver.released() && retained(&lab.driver));
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &lab.driver.control.authority.operation),
        Err(Error::Busy)
    ));
}
fn queued(lab: &Lab, caller: Arc<Caller>, request: Request) -> oneshot::Receiver<Result<()>> {
    let (reply, done) = oneshot::channel();
    assert!(
        lab.driver
            .commands
            .try_send(Job {
                caller,
                request,
                reply
            })
            .is_ok()
    );
    done
}
async fn answer(done: oneshot::Receiver<Result<()>>) -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(30), done)
        .await
        .unwrap()
        .unwrap()
}
async fn joined_detached(lab: &Lab, status: FlowStatus) {
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        lab.driver.wait_stopped(),
    )
    .await
    .unwrap();
    assert!(lab.driver.result.lock().unwrap().as_ref().unwrap().is_ok());
    let body = lab.driver.body.lock().await;
    assert!(body.task.is_none() && body.joined.is_some());
    assert!(body.engine.is_none() && body.joined_owner.is_none());
    drop(body);
    assert!(lab.driver.released() && !retained(&lab.driver));
    assert!(lab.driver.control.authority.lock.lock().unwrap().is_none());
    let events = lab
        .api
        .store
        .events(Some(&lab.driver.control.authority.flow))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .count(),
        1
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e.kind.as_str(), "NodeFailed" | "FlowFailed"))
    );
    assert_eq!(
        lab.api
            .store
            .flow(&lab.driver.control.authority.flow)
            .unwrap()
            .status,
        status
    );
    drop(Store::maintenance_lock(&lab.path, &lab.driver.control.authority.operation).unwrap());
    drop(Store::maintenance_lock(&lab.path, &lab.driver.control.authority.flow).unwrap());
    lab.api.store.verify_chain().unwrap();
}
async fn complete(lab: &Lab) {
    let approvals = lab
        .api
        .approvals(&lab.caller, &lab.driver.control.authority.operation)
        .unwrap();
    assert_eq!(approvals.len(), 1);
    let request = parse(
        json!({"v":1,"action":"decide","operationId":lab.driver.control.authority.operation,
        "controllerEpoch":lab.driver.control.authority.epoch,"requestId":approvals[0].request_id,
        "generation":approvals[0].generation,"decision":"approve"}),
    );
    lab.driver.control.decide(&lab.caller, &request).unwrap();
    assert!(
        lab.api
            .store
            .flow_output(&lab.driver.control.authority.flow)
            .unwrap()
            .is_none()
    );
    let request = command(lab, "continue");
    lab.driver.admit_request(&lab.caller, &request).unwrap();
    answer(queued(lab, lab.caller.clone(), request))
        .await
        .unwrap();
    joined_detached(lab, FlowStatus::Succeeded).await;
    let events = lab
        .api
        .store
        .events(Some(&lab.driver.control.authority.flow))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        0
    );
}

#[tokio::test(flavor = "current_thread")]
async fn independent_request_caller_distinct_real_service_session_cannot_inherit_owner() {
    let lab = fixture();
    paused(&lab).await;
    let cached = lab.service.caller(&lab.headers).unwrap();
    assert!(Arc::ptr_eq(&cached.caller, &lab.caller));
    let restarted = service(&lab.path);
    let new = restarted.caller(&lab.headers).unwrap();
    assert_eq!(new.caller.principal, lab.caller.principal);
    assert_ne!(new.caller.session, lab.caller.session);
    let before = history(&lab);
    for action in ["continue", "cancel"] {
        assert!(matches!(
            lab.driver
                .admit_request(&new.caller, &command(&lab, action)),
            Err(Error::PermissionDenied)
        ));
    }
    assert_eq!(history(&lab), before);
    still_owned(&lab);
    complete(&lab).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_request_caller_raw_wrong_session_refused_without_stopping_real_owner() {
    let lab = fixture();
    paused(&lab).await;
    let fresh = service(&lab.path)
        .caller(&lab.headers)
        .unwrap()
        .caller
        .clone();
    let before = history(&lab);
    for action in ["continue", "cancel"] {
        assert!(matches!(
            answer(queued(&lab, fresh.clone(), command(&lab, action))).await,
            Err(Error::PermissionDenied)
        ));
        still_owned(&lab);
        assert_eq!(history(&lab), before);
    }
    complete(&lab).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_request_caller_stale_epoch_wrong_operation_and_command_are_nonfatal() {
    let lab = fixture();
    paused(&lab).await;
    let a = &lab.driver.control.authority;
    let bad = [
        parse(
            json!({"v":1,"action":"continue","operationId":a.operation,"controllerEpoch":a.epoch+1}),
        ),
        parse(
            json!({"v":1,"action":"continue","operationId":"op_00000000000000000000000000000000","controllerEpoch":a.epoch}),
        ),
        command(&lab, "attach"),
    ];
    let before = history(&lab);
    for request in bad {
        assert!(lab.driver.admit_request(&lab.caller, &request).is_err());
        assert!(
            answer(queued(&lab, lab.caller.clone(), request))
                .await
                .is_err()
        );
        assert_eq!(history(&lab), before);
        still_owned(&lab);
    }
    complete(&lab).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_request_caller_real_revocation_after_queue_before_consumer_is_rejected() {
    let mut lab = fixture();
    paused(&lab).await;
    let request = command(&lab, "continue");
    lab.driver.admit_request(&lab.caller, &request).unwrap();
    let before = history(&lab);
    // current_thread: try_send and synchronous revocation contain no await,
    // so the queued consumer cannot run between these actual operations.
    let done = queued(&lab, lab.caller.clone(), request);
    lab.api.revoke_principal(&lab.caller.principal).unwrap();
    assert!(matches!(answer(done).await, Err(Error::PermissionDenied)));
    assert_eq!(history(&lab), before);
    still_owned(&lab);
    assert!(
        lab.api
            .inspect(&lab.caller, &lab.driver.control.authority.operation)
            .is_err()
    );
    lab.driver.request_stop();
    joined_detached(&lab, FlowStatus::WaitingHuman).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_request_caller_valid_durable_cancel_is_not_reissued_by_consumer() {
    let lab = fixture();
    paused(&lab).await;
    let request = command(&lab, "cancel");
    lab.driver.admit_request(&lab.caller, &request).unwrap();
    let view = lab.driver.control.cancel(&lab.caller, &request).unwrap();
    assert_eq!(view.status, FlowStatus::Cancelled);
    let events = lab
        .api
        .store
        .events(Some(&lab.driver.control.authority.flow))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        1
    );
    answer(queued(&lab, lab.caller.clone(), request))
        .await
        .unwrap();
    joined_detached(&lab, FlowStatus::Cancelled).await;
    let events = lab
        .api
        .store
        .events(Some(&lab.driver.control.authority.flow))
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        1
    );
}
