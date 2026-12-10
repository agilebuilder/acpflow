//! Independent v0.14.2 authorization acceptance tests. No public enablement or
//! Q/D/native completion is inferred from a memory fence or a retained token.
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

struct Lab {
    api: Integration,
    caller: Arc<Caller>,
    credential: Credential,
    driver: Arc<Driver>,
    revision: String,
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn lab(guard2: bool, code: bool, read_only: bool) -> Lab {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-detach-accept-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _evidence = directory.keep();
    eprintln!("DETACH_ACCEPT_TASK_ROOT={}", root.display());
    let database = root.join("state.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    if guard2 {
        let backup = root.join("original");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            crate::integration::upgrade::guard2(&database, &backup.join("state.db")).unwrap(),
            2
        );
    }
    let (nodes, edges) = if code {
        (
            json!([{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return {ok: true};"}]),
            json!([{"id":"entry","from":"start","to":"compute"},{"id":"exit","from":"compute","to":"end"}]),
        )
    } else if read_only {
        (
            json!([{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return {ok: true};"},{"id":"route","type":"gate","input":{"source":"nodes.compute.output"},"default_edge":"exit"}]),
            json!([{"id":"entry","from":"start","to":"compute"},{"id":"computed","from":"compute","to":"route"},{"id":"exit","from":"route","to":"end"}]),
        )
    } else {
        (
            json!([{"id":"review","type":"approval","input":{"template":"Review the independent operation"},"approve_edge":"yes","reject_edge":"no"},{"id":"route","type":"gate","input":{"source":"nodes.review.output"},"default_edge":"exit"}]),
            json!([{"id":"entry","from":"start","to":"review"},{"id":"yes","from":"review","to":"route"},{"id":"no","from":"review","to":"route"},{"id":"exit","from":"route","to":"end"}]),
        )
    };
    let source = root.join("definition.json");
    std::fs::write(&source, serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"detach-accept-independent","contract_version":"1"},"runtimes":{},"nodes":nodes,"edges":edges})).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    let mut api = Integration::open(&database).unwrap();
    let revision = if read_only {
        api.register_workflow("detach-accept-independent", &definition, &root)
            .unwrap()
    } else {
        api.register_approval_workflow("detach-accept-independent", &definition, &root)
            .unwrap()
    };
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "detach-accept-independent", &revision)
        .unwrap();
    let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
    let controller = api.start(&caller, &request(json!({"v":1,"action":"start","workflow":"detach-accept-independent","revision":revision,"input":{},"idempotencyKey":"independent-owner"}))).unwrap().controller.unwrap();
    let driver = Driver::register(controller, caller.clone()).unwrap();
    Lab {
        api,
        caller,
        credential,
        driver,
        revision,
    }
}
fn detach(lab: &Lab) -> Request {
    request(
        json!({"v":1,"action":"detach","operationId":lab.driver.control.authority.operation,"controllerEpoch":lab.driver.control.authority.epoch}),
    )
}
fn event_snapshot(lab: &Lab) -> Vec<String> {
    lab.api
        .store
        .events(Some(&lab.driver.control.authority.flow))
        .unwrap()
        .iter()
        .map(|event| crate::event::encode(event).unwrap())
        .collect()
}
fn actual_retained(lab: &Lab) {
    assert!(
        registry()
            .lock()
            .unwrap()
            .get(&lab.driver.key)
            .unwrap()
            .iter()
            .any(|entry| Arc::ptr_eq(entry, &lab.driver))
    );
    assert!(!lab.driver.released());
    assert!(matches!(
        Store::maintenance_lock(
            &lab.driver.control.path,
            &lab.driver.control.authority.operation
        ),
        Err(crate::Error::Busy)
    ));
}
async fn unaccepted(lab: &Lab, original: &[String]) {
    assert!(lab.driver.control.authority.live.load(Ordering::Acquire));
    actual_retained(lab);
    let body = lab.driver.body.lock().await;
    assert!(
        !body
            .detach
            .accepted(&lab.driver.identity, &lab.driver.control.authority)
    );
    assert!(Arc::ptr_eq(
        &body.held.as_ref().unwrap().authority,
        &lab.driver.control.authority
    ));
    assert!(body.engine.is_none() && body.task.is_none() && body.joined.is_none());
    assert_eq!(event_snapshot(lab), original);
}
#[tokio::test(flavor = "current_thread")]
async fn independent_detach_accept_exact_registered_owner_and_no_completion_authority() {
    let lab = lab(true, false, false);
    let original = event_snapshot(&lab);
    lab.driver
        .accept_detach(&lab.caller, &detach(&lab))
        .await
        .unwrap();
    assert!(!lab.driver.control.authority.live.load(Ordering::Acquire));
    actual_retained(&lab);
    {
        let body = lab.driver.body.lock().await;
        assert!(
            body.detach
                .accepted(&lab.driver.identity, &lab.driver.control.authority)
        );
        assert!(
            !body
                .detach
                .accepted(&Arc::new(()), &lab.driver.control.authority)
        );
        assert!(Arc::ptr_eq(
            &body.held.as_ref().unwrap().authority,
            &lab.driver.control.authority
        ));
        assert!(body.engine.is_none() && body.task.is_none() && body.joined.is_none());
    }
    assert_eq!(
        event_snapshot(&lab),
        original,
        "acceptance must not forge Q/D/cancellation or business events"
    );
    assert_eq!(
        lab.api
            .inspect(&lab.caller, &lab.driver.control.authority.operation)
            .unwrap()
            .controller_phase,
        crate::integration::facade::ControllerPhase::Active
    );
    let store = lab.driver.control.store().unwrap();
    assert!(
        store
            .connection
            .execute(
                "UPDATE flow_instances SET status=status WHERE id=?1",
                [&lab.driver.control.authority.flow]
            )
            .is_err(),
        "the accepted token must not restore SQL business authority"
    );
    assert!(matches!(
        lab.driver.accept_detach(&lab.caller, &detach(&lab)).await,
        Err(crate::Error::Busy)
    ));
    assert_eq!(event_snapshot(&lab), original);
}
#[tokio::test(flavor = "current_thread")]
async fn independent_detach_accept_foreign_identity_stale_request_and_actual_lock_refuse() {
    let mut lab = lab(true, false, false);
    let original = event_snapshot(&lab);
    let (foreign, credential) = lab.api.create_principal().unwrap();
    lab.api
        .allow_workflow(&foreign, "detach-accept-independent", &lab.revision)
        .unwrap();
    let foreign = lab.api.authenticate(&foreign, &credential).unwrap();
    let another_session = lab
        .api
        .authenticate(&lab.caller.principal, &lab.credential)
        .unwrap();
    let another_installation = Caller {
        installation: "foreign-installation".into(),
        principal: lab.caller.principal.clone(),
        session: lab.caller.session.clone(),
    };
    for caller in [&foreign, &another_session, &another_installation] {
        assert!(
            lab.driver
                .accept_detach(caller, &detach(&lab))
                .await
                .is_err()
        );
        unaccepted(&lab, &original).await;
    }
    for command in [
        request(
            json!({"v":1,"action":"detach","operationId":lab.driver.control.authority.operation,"controllerEpoch":2}),
        ),
        request(
            json!({"v":1,"action":"detach","operationId":"op_00000000000000000000000000000000","controllerEpoch":1}),
        ),
        request(
            json!({"v":1,"action":"continue","operationId":lab.driver.control.authority.operation,"controllerEpoch":1}),
        ),
    ] {
        assert!(
            lab.driver
                .accept_detach(&lab.caller, &command)
                .await
                .is_err()
        );
        unaccepted(&lab, &original).await;
    }
    let actual = lab
        .driver
        .control
        .authority
        .lock
        .lock()
        .unwrap()
        .take()
        .unwrap();
    assert!(
        lab.driver
            .accept_detach(&lab.caller, &detach(&lab))
            .await
            .is_err()
    );
    *lab.driver.control.authority.lock.lock().unwrap() = Some(actual);
    unaccepted(&lab, &original).await;
    {
        let mut body = lab.driver.body.lock().await;
        assert!(
            body.detach
                .accept(
                    &Arc::new(()),
                    &lab.driver.control.authority,
                    &lab.driver.control.path,
                    &lab.caller,
                    &detach(&lab)
                )
                .is_err()
        );
    }
    unaccepted(&lab, &original).await;
}
#[tokio::test(flavor = "current_thread")]
async fn independent_detach_accept_current_role_and_qualified_profile_are_required() {
    for mode in ["principal", "session"] {
        let mut lab = lab(true, false, false);
        let original = event_snapshot(&lab);
        match mode {
            "principal" => lab.api.revoke_principal(&lab.caller.principal).unwrap(),
            "session" => {
                lab.api
                    .store
                    .connection
                    .execute(
                        "UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",
                        [&lab.caller.session],
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            lab.driver
                .accept_detach(&lab.caller, &detach(&lab))
                .await
                .is_err()
        );
        unaccepted(&lab, &original).await;
    }
    // Existing operations retain their referenced creation-scope association.
    // This is FK refusal evidence, not a successful runtime scope revocation
    // or an acceptance test with a missing scope.
    let scope = lab(true, false, false);
    let original = event_snapshot(&scope);
    let association = || -> (String, String, String) {
        scope
            .api
            .store
            .connection
            .query_row(
                "SELECT s.principal_id,s.workflow_id,s.revision FROM integration_scopes s JOIN integration_operations o USING(principal_id,workflow_id,revision) WHERE o.operation_id=?1",
                [&scope.driver.control.authority.operation],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    };
    let expected = (
        scope.caller.principal.clone(),
        "detach-accept-independent".to_owned(),
        scope.revision.clone(),
    );
    assert_eq!(association(), expected);
    let refusal = scope
        .api
        .store
        .connection
        .execute(
            "DELETE FROM integration_scopes WHERE principal_id=?1",
            [&scope.caller.principal],
        )
        .unwrap_err();
    assert!(matches!(
        refusal,
        rusqlite::Error::SqliteFailure(error, _)
            if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
    ));
    assert!(scope.api.store.connection.is_autocommit());
    assert_eq!(association(), expected);
    unaccepted(&scope, &original).await;
    for (guard2, code, read_only) in [
        (false, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let lab = lab(guard2, code, read_only);
        let original = event_snapshot(&lab);
        assert!(
            lab.driver
                .accept_detach(&lab.caller, &detach(&lab))
                .await
                .is_err()
        );
        unaccepted(&lab, &original).await;
    }
}
#[tokio::test(flavor = "current_thread")]
async fn independent_detach_accept_known_rollback_retry_and_unknown_observation_are_distinct() {
    use crate::integration::cleanup::authorized_detach::{TestFault, set_test_fault};
    let rollback = lab(true, false, false);
    let original = event_snapshot(&rollback);
    set_test_fault(TestFault::AbortBeforeCommit);
    assert!(matches!(
        rollback
            .driver
            .accept_detach(&rollback.caller, &detach(&rollback))
            .await,
        Err(crate::Error::Storage)
    ));
    unaccepted(&rollback, &original).await;
    rollback
        .driver
        .accept_detach(&rollback.caller, &detach(&rollback))
        .await
        .unwrap();
    assert!(
        !rollback
            .driver
            .control
            .authority
            .live
            .load(Ordering::Acquire)
    );
    assert_eq!(event_snapshot(&rollback), original);
    let unknown = lab(true, false, false);
    let original = event_snapshot(&unknown);
    set_test_fault(TestFault::LoseObservation);
    assert!(matches!(
        unknown
            .driver
            .accept_detach(&unknown.caller, &detach(&unknown))
            .await,
        Err(crate::Error::Busy)
    ));
    unaccepted(&unknown, &original).await;
    for _ in 0..2 {
        assert!(matches!(
            unknown
                .driver
                .accept_detach(&unknown.caller, &detach(&unknown))
                .await,
            Err(crate::Error::Busy)
        ));
        unaccepted(&unknown, &original).await;
    }
}
#[tokio::test(flavor = "current_thread")]
async fn independent_detach_accept_after_known_acceptance_unwind_fences_retained_owner() {
    use crate::integration::cleanup::authorized_detach::{TestFault, set_test_fault};
    use futures_util::FutureExt;
    let lab = lab(true, false, false);
    let original = event_snapshot(&lab);
    set_test_fault(TestFault::PanicAfterAcceptance);
    let command = detach(&lab);
    let result = std::panic::AssertUnwindSafe(lab.driver.accept_detach(&lab.caller, &command))
        .catch_unwind()
        .await;
    assert!(result.is_err());
    assert!(!lab.driver.control.authority.live.load(Ordering::Acquire));
    actual_retained(&lab);
    assert!(
        lab.driver
            .body
            .lock()
            .await
            .detach
            .accepted(&lab.driver.identity, &lab.driver.control.authority)
    );
    assert_eq!(event_snapshot(&lab), original);
    assert!(
        lab.driver.control.authority.callback_gate.is_poisoned(),
        "the injected panic occurred while holding the actual callback gate"
    );
}
#[tokio::test(flavor = "current_thread")]
async fn independent_detach_accept_revocation_after_acceptance_keeps_fence_not_observation() {
    use crate::integration::cleanup::authorized_detach::after_accept;
    let lab = lab(true, false, false);
    let original = event_snapshot(&lab);
    let authority = lab.driver.control.authority.clone();
    let database = lab.driver.control.path.clone();
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let marker = reached.clone();
    after_accept(move || {
        assert!(
            authority.live.load(Ordering::Acquire),
            "known acceptance and memory fence are distinct points"
        );
        assert!(
            matches!(
                authority.callback_gate.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ),
            "the actual callback gate must still be held at acceptance"
        );
        let mut api = Integration::open(&database).unwrap();
        api.revoke_principal(&authority.principal).unwrap();
        marker.store(true, Ordering::Release);
    });
    lab.driver
        .accept_detach(&lab.caller, &detach(&lab))
        .await
        .unwrap();
    assert!(reached.load(Ordering::Acquire));
    assert!(!lab.driver.control.authority.live.load(Ordering::Acquire));
    assert!(
        lab.driver
            .body
            .lock()
            .await
            .detach
            .accepted(&lab.driver.identity, &lab.driver.control.authority)
    );
    assert!(
        lab.api
            .inspect(&lab.caller, &lab.driver.control.authority.operation)
            .is_err(),
        "incurred cleanup cannot bypass revoked observation rights"
    );
    actual_retained(&lab);
    assert_eq!(event_snapshot(&lab), original);
    assert!(
        lab.driver
            .control
            .authority
            .callback_gate
            .try_lock()
            .is_ok()
    );
}
