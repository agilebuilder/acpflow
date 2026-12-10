//! Independent original-Store Quiescing evidence; no join/native/D proof.
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        cleanup::authorized_detach::{QuiescingFault, Slot, quiescing_fault},
        facade::{Caller, Integration},
        request::Request,
    },
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

struct Lab {
    api: Integration,
    caller: Arc<Caller>,
    driver: Arc<Driver>,
    initial: Vec<String>,
    initial_status: crate::state::FlowStatus,
    path: PathBuf,
}

fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

fn lab() -> Lab {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-authorized-q-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _evidence = directory.keep();
    eprintln!("AUTHORIZED_Q_TASK_ROOT={}", root.display());
    let database = root.join("operations.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    let backup = root.join("guard-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap(),
        2
    );
    let definition = root.join("approval.json");
    std::fs::write(&definition, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"independent-q","contract_version":"1"},
        "runtimes":{},
        "nodes":[
            {"id":"review","type":"approval","input":{"template":"Independent Q approval"},"approve_edge":"forward-yes","reject_edge":"forward-no"},
            {"id":"decision","type":"gate","input":{"source":"nodes.review.output"},"default_edge":"finish"}
        ],
        "edges":[
            {"id":"begin","from":"start","to":"review"},
            {"id":"forward-yes","from":"review","to":"decision"},
            {"id":"forward-no","from":"review","to":"decision"},
            {"id":"finish","from":"decision","to":"end"}
        ]
    })).unwrap()).unwrap();
    let loaded = LoadedDefinition::load(&definition).unwrap();
    let mut api = Integration::open(&database).unwrap();
    let revision = api
        .register_approval_workflow("independent-q", &loaded, &root)
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "independent-q", &revision)
        .unwrap();
    let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
    api.store.register_consumer("independent-q", 1).unwrap();
    let controller = api
        .start(
            &caller,
            &request(json!({
                "v":1,"action":"start","workflow":"independent-q","revision":revision,
                "input":{"case":"retained-q"},"idempotencyKey":"q-proof-one"
            })),
        )
        .unwrap()
        .controller
        .unwrap();
    let path = api.store.database_path().to_owned();
    let initial_status = api.store.flow(controller.flow_id()).unwrap().status;
    let driver = Driver::register(controller, caller.clone()).unwrap();
    let initial = events(&api, &driver);
    Lab {
        api,
        caller,
        driver,
        initial,
        initial_status,
        path,
    }
}

fn detach(lab: &Lab) -> Request {
    request(
        json!({"v":1,"action":"detach","operationId":lab.driver.control.authority.operation,
        "controllerEpoch":lab.driver.control.authority.epoch}),
    )
}

fn events(api: &Integration, driver: &Driver) -> Vec<String> {
    api.store
        .events(Some(&driver.control.authority.flow))
        .unwrap()
        .iter()
        .map(|event| crate::event::encode(event).unwrap())
        .collect()
}

fn q_id(lab: &Lab) -> String {
    format!(
        "{}:controller-quiescing:{}",
        lab.driver.control.authority.flow, lab.driver.control.authority.epoch
    )
}

fn q_count(lab: &Lab) -> usize {
    lab.api
        .store
        .events(Some(&lab.driver.control.authority.flow))
        .unwrap()
        .iter()
        .filter(|event| event.kind == "IntegrationDriverQuiescing")
        .count()
}

fn q_outbox(lab: &Lab) -> i64 {
    lab.api
        .store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM outbox WHERE consumer_id='independent-q' AND event_id=?1",
            [q_id(lab)],
            |row| row.get(0),
        )
        .unwrap()
}

fn phase(lab: &Lab) -> String {
    lab.api
        .store
        .connection
        .query_row(
            "SELECT phase FROM integration_controllers WHERE operation_id=?1",
            [&lab.driver.control.authority.operation],
            |row| row.get(0),
        )
        .unwrap()
}

fn retained(lab: &Lab) {
    assert!(
        registry()
            .lock()
            .unwrap()
            .get(&lab.driver.key)
            .unwrap()
            .iter()
            .any(|owner| Arc::ptr_eq(owner, &lab.driver))
    );
    assert!(!lab.driver.released());
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &lab.driver.control.authority.operation),
        Err(crate::Error::Busy)
    ));
}

fn no_completion(lab: &Lab) {
    retained(lab);
    assert_eq!(
        lab.api
            .store
            .flow(&lab.driver.control.authority.flow)
            .unwrap()
            .status,
        lab.initial_status
    );
    assert!(
        !lab.api
            .store
            .events(Some(&lab.driver.control.authority.flow))
            .unwrap()
            .iter()
            .any(|event| matches!(
                event.kind.as_str(),
                "IntegrationDriverDetached"
                    | "CancelRequested"
                    | "FlowFailed"
                    | "FlowCancelled"
                    | "AgentLaunchClosed"
            ))
    );
}

fn store_identity(body: &Body) -> usize {
    body.detach.original_store().unwrap() as *const Store as usize
}

fn held_controller(body: &Body, driver: &Driver) {
    assert!(Arc::ptr_eq(
        &body.held.as_ref().unwrap().authority,
        &driver.control.authority
    ));
    assert!(
        body.engine.is_none() && body.task.is_none() && body.joined.is_none(),
        "a Q receipt cannot manufacture an Engine or a joined/stopped driver"
    );
}

async fn accept(lab: &Lab) {
    lab.driver
        .accept_detach(&lab.caller, &detach(lab))
        .await
        .unwrap();
    assert!(!lab.driver.control.authority.live.load(Ordering::Acquire));
    assert_eq!(events(&lab.api, &lab.driver), lab.initial);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_authorized_q_requires_actual_accepted_entry_and_authority() {
    let owner = lab();
    {
        let mut body = owner.driver.body.lock().await;
        assert!(matches!(
            body.detach
                .quiesce(&owner.driver.identity, &owner.driver.control.authority),
            Err(crate::Error::PermissionDenied)
        ));
        assert!(body.detach.original_store().is_none());
        assert!(!body.detach.has_q_attempt() && !body.detach.has_q_lease());
    }
    assert!(owner.driver.control.authority.live.load(Ordering::Acquire));
    assert_eq!(events(&owner.api, &owner.driver), owner.initial);
    accept(&owner).await;
    let foreign = lab();
    let mut body = owner.driver.body.lock().await;
    let original = store_identity(&body);
    assert!(matches!(
        body.detach
            .quiesce(&Arc::new(()), &owner.driver.control.authority),
        Err(crate::Error::PermissionDenied)
    ));
    assert!(matches!(
        body.detach
            .quiesce(&owner.driver.identity, &foreign.driver.control.authority),
        Err(crate::Error::PermissionDenied)
    ));
    assert_eq!(store_identity(&body), original);
    assert!(!body.detach.has_q_attempt() && !body.detach.has_q_lease());
    assert!(
        !body
            .detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert_eq!(q_count(&owner), 0);
    held_controller(&body, &owner.driver);
    no_completion(&owner);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_authorized_q_known_commit_is_exact_idempotent_and_retained() {
    let owner = lab();
    accept(&owner).await;
    let mut body = owner.driver.body.lock().await;
    let original = store_identity(&body);
    body.detach
        .quiesce(&owner.driver.identity, &owner.driver.control.authority)
        .unwrap();
    assert!(
        body.detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert!(body.detach.has_q_attempt() && body.detach.has_q_lease());
    assert_eq!(store_identity(&body), original);
    let after = events(&owner.api, &owner.driver);
    assert_eq!(after.len(), owner.initial.len() + 1);
    let entry = owner
        .api
        .store
        .events(Some(&owner.driver.control.authority.flow))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(entry.event_id, q_id(&owner));
    assert_eq!(entry.kind, "IntegrationDriverQuiescing");
    assert_eq!(
        entry.payload["operation_id"],
        owner.driver.control.authority.operation
    );
    assert_eq!(
        entry.payload["controller_epoch"],
        owner.driver.control.authority.epoch
    );
    assert_eq!(entry.payload["reason"], "detach_driver");
    assert_eq!(q_outbox(&owner), 1);
    assert_eq!(phase(&owner), "quiescing");
    assert!(matches!(
        Store::maintenance_lock(&owner.path, &owner.driver.control.authority.flow),
        Err(crate::Error::Busy)
    ));
    let store = body.detach.original_store().unwrap();
    assert!(store.connection.is_autocommit());
    assert!(
        store
            .integration_context
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|authority| Arc::ptr_eq(authority, &owner.driver.control.authority))
    );
    assert!(
        store
            .connection
            .execute(
                "UPDATE flow_instances SET status=status WHERE id=?1",
                [&owner.driver.control.authority.flow]
            )
            .is_err(),
        "Q must not leave a broad business write grant"
    );
    body.detach
        .quiesce(&owner.driver.identity, &owner.driver.control.authority)
        .unwrap();
    assert_eq!(events(&owner.api, &owner.driver), after);
    assert_eq!(q_count(&owner), 1);
    assert_eq!(q_outbox(&owner), 1);
    assert_eq!(store_identity(&body), original);
    held_controller(&body, &owner.driver);
    no_completion(&owner);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_authorized_q_busy_family_lock_keeps_owner_for_explicit_retry() {
    let owner = lab();
    let active =
        Store::maintenance_lock(&owner.path, &owner.driver.control.authority.flow).unwrap();
    accept(&owner).await;
    let mut body = owner.driver.body.lock().await;
    let original = store_identity(&body);
    assert!(matches!(
        body.detach
            .quiesce(&owner.driver.identity, &owner.driver.control.authority),
        Err(crate::Error::Busy)
    ));
    assert_eq!(store_identity(&body), original);
    assert!(!body.detach.has_q_attempt() && !body.detach.has_q_lease());
    assert_eq!(events(&owner.api, &owner.driver), owner.initial);
    assert_eq!(phase(&owner), "active");
    held_controller(&body, &owner.driver);
    no_completion(&owner);
    drop(active);
    // This releases one genuine fixture lock; it is not a driver join proof.
    body.detach
        .quiesce(&owner.driver.identity, &owner.driver.control.authority)
        .unwrap();
    assert_eq!(store_identity(&body), original);
    assert!(
        body.detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert_eq!(q_count(&owner), 1);
    no_completion(&owner);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_authorized_q_rollback_requires_reconcile_then_new_explicit_write() {
    let owner = lab();
    accept(&owner).await;
    let mut body = owner.driver.body.lock().await;
    let original = store_identity(&body);
    quiescing_fault(QuiescingFault::AbortBeforeCommit);
    assert!(matches!(
        body.detach
            .quiesce(&owner.driver.identity, &owner.driver.control.authority),
        Err(crate::Error::Storage)
    ));
    assert!(body.detach.has_q_attempt() && body.detach.has_q_lease());
    assert!(
        !body
            .detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert!(
        body.detach
            .original_store()
            .unwrap()
            .connection
            .is_autocommit()
    );
    assert_eq!(store_identity(&body), original);
    assert_eq!(q_count(&owner), 0);
    assert_eq!(q_outbox(&owner), 0);
    assert_eq!(events(&owner.api, &owner.driver), owner.initial);
    assert!(matches!(
        body.detach
            .quiesce(&owner.driver.identity, &owner.driver.control.authority),
        Err(crate::Error::Busy)
    ));
    assert!(!body.detach.has_q_attempt());
    assert!(body.detach.has_q_lease());
    assert_eq!(
        q_count(&owner),
        0,
        "reconciliation must not hide a second mutation"
    );
    assert_eq!(phase(&owner), "active");
    assert_eq!(events(&owner.api, &owner.driver), owner.initial);
    body.detach
        .quiesce(&owner.driver.identity, &owner.driver.control.authority)
        .unwrap();
    assert_eq!(store_identity(&body), original);
    assert!(
        body.detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert_eq!(q_count(&owner), 1);
    assert_eq!(q_outbox(&owner), 1);
    held_controller(&body, &owner.driver);
    no_completion(&owner);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_authorized_q_unknown_commit_and_dropped_waiter_keep_exact_attempt() {
    let owner = lab();
    accept(&owner).await;
    let mut body = owner.driver.body.lock().await;
    let original = store_identity(&body);
    quiescing_fault(QuiescingFault::BlockConfirmation);
    assert!(matches!(
        body.detach
            .quiesce(&owner.driver.identity, &owner.driver.control.authority),
        Err(crate::Error::Busy)
    ));
    assert_eq!(phase(&owner), "quiescing");
    assert_eq!(q_count(&owner), 1);
    assert_eq!(q_outbox(&owner), 1);
    assert!(
        !body
            .detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority),
        "phase presence is not the retained commit confirmation"
    );
    assert!(body.detach.has_q_attempt() && body.detach.has_q_lease());
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = entered.clone();
    let driver = owner.driver.clone();
    let waiter = tokio::spawn(async move {
        signal.notify_one();
        let mut body = driver.body.lock().await;
        body.detach
            .quiesce(&driver.identity, &driver.control.authority)
    });
    entered.notified().await;
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    assert_eq!(store_identity(&body), original);
    assert!(body.detach.has_q_attempt() && body.detach.has_q_lease());
    assert!(
        !body
            .detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert!(matches!(
        Store::maintenance_lock(&owner.path, &owner.driver.control.authority.flow),
        Err(crate::Error::Busy)
    ));
    let mut substitute = Slot::new(
        owner.driver.identity.clone(),
        owner.driver.control.authority.clone(),
    );
    assert!(
        matches!(
            substitute.quiesce(&owner.driver.identity, &owner.driver.control.authority),
            Err(crate::Error::PermissionDenied)
        ),
        "a fresh slot cannot adopt mere persisted Q phase"
    );
    assert!(substitute.original_store().is_none());
    no_completion(&owner);
    body.detach
        .quiesce(&owner.driver.identity, &owner.driver.control.authority)
        .unwrap();
    assert_eq!(store_identity(&body), original);
    assert!(
        body.detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert_eq!(q_count(&owner), 1);
    assert_eq!(q_outbox(&owner), 1);
    held_controller(&body, &owner.driver);
    no_completion(&owner);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_authorized_q_revocation_keeps_cleanup_not_observation() {
    let mut owner = lab();
    accept(&owner).await;
    owner.api.revoke_principal(&owner.caller.principal).unwrap();
    assert!(
        owner
            .api
            .inspect(&owner.caller, &owner.driver.control.authority.operation)
            .is_err()
    );
    let mut body = owner.driver.body.lock().await;
    let original = store_identity(&body);
    quiescing_fault(QuiescingFault::LoseObservation);
    body.detach
        .quiesce(&owner.driver.identity, &owner.driver.control.authority)
        .unwrap();
    // This fault permits immediate exact reconciliation; it is not a retained
    // between-call unknown-state claim (the preceding group covers that).
    assert!(
        body.detach
            .quiescing(&owner.driver.identity, &owner.driver.control.authority)
    );
    assert_eq!(store_identity(&body), original);
    assert_eq!(q_count(&owner), 1);
    assert_eq!(q_outbox(&owner), 1);
    assert!(
        owner
            .api
            .inspect(&owner.caller, &owner.driver.control.authority.operation)
            .is_err()
    );
    held_controller(&body, &owner.driver);
    no_completion(&owner);
}
