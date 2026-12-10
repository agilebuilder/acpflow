//! Independent retained cold fencing, original v0.13/v0.14.1 obligations.
//! Reviewer-owned Approval setup and assertions; no subprocess or native proof.
use super::*;

use crate::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Controller, ControllerPhase, Credential, Integration},
        request::Request,
    },
    store::Store,
};
use serde_json::{Value, json};
use std::sync::Arc;

struct Lab {
    api: Integration,
    owner: String,
    credential: Credential,
    creator: Caller,
    controller: Controller,
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn fixture() -> Lab {
    fixture_format(true)
}
fn fixture_format(guard2: bool) -> Lab {
    let temp = tempfile::Builder::new()
        .prefix("acpflow-cold-fencing-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let _retained = temp.keep();
    eprintln!("COLD_FENCING_TASK_ROOT={}", root.display());
    let database = root.join("controller.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    let backup = root.join("private-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    if guard2 {
        assert_eq!(
            crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap(),
            2
        );
    }
    let path = root.join("review.json");
    std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"acquisition-review","contract_version":"1"},
        "runtimes":{},
        "nodes":[{"id":"human","type":"approval","title":"Independent review",
            "input":{"template":"Review the request"},"approve_edge":"approved","reject_edge":"rejected"}],
        "edges":[{"id":"begin","from":"start","to":"human"},
            {"id":"approved","from":"human","to":"end"},{"id":"rejected","from":"human","to":"end"}]
    })).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let mut api = Integration::open(&database).unwrap();
    api.store.register_consumer("acquisition-audit", 1).unwrap();
    let revision = api
        .register_approval_workflow("acquisition-review", &definition, &root)
        .unwrap();
    let (owner, credential) = api.create_principal().unwrap();
    api.allow_workflow(&owner, "acquisition-review", &revision)
        .unwrap();
    let creator = api.authenticate(&owner, &credential).unwrap();
    let controller = api
        .start(
            &creator,
            &request(json!({"v":1,"action":"start",
        "workflow":"acquisition-review","revision":revision,"input":{"business":"preserve"},
        "idempotencyKey":"independent-acquisition"})),
        )
        .unwrap()
        .controller
        .unwrap();
    Lab {
        api,
        owner,
        credential,
        creator,
        controller,
    }
}

struct Disk {
    api: Integration,
    owner: String,
    credential: Credential,
    creator: Caller,
    installation: String,
    operation: String,
    flow: String,
    path: std::path::PathBuf,
}
fn release(lab: Lab) -> Disk {
    let Lab {
        api,
        owner,
        credential,
        creator,
        controller,
    } = lab;
    let installation = creator.installation.clone();
    let operation = controller.operation_id().to_owned();
    let flow = controller.flow_id().to_owned();
    let path = api.store.database_path().to_owned();
    drop(controller);
    Disk {
        api,
        owner,
        credential,
        creator,
        installation,
        operation,
        flow,
        path,
    }
}
fn hashes(api: &Integration, flow: &str) -> Vec<String> {
    api.store
        .events(Some(flow))
        .unwrap()
        .into_iter()
        .map(|e| e.hash)
        .collect()
}
fn refused_business(cold: &mut ColdOwner) {
    assert!(!cold.authority.live.load(Ordering::Acquire));
    assert!(!cold.authority.tool_permissions && !cold.authority.questions);
    assert!(crate::integration::guard::check(&cold.store.connection, &cold.identity.flow).is_err());
    let before = cold
        .store
        .events(Some(&cold.identity.flow))
        .unwrap()
        .into_iter()
        .map(|e| e.hash)
        .collect::<Vec<_>>();
    let node = crate::store::node_instance_id(&cold.identity.flow, "human");
    assert!(cold.store.start_node(&node, "cold-must-not-start").is_err());
    let after = cold
        .store
        .events(Some(&cold.identity.flow))
        .unwrap()
        .into_iter()
        .map(|e| e.hash)
        .collect::<Vec<_>>();
    assert_eq!(
        before, after,
        "a cleanup-only read owner must not append business events"
    );
    assert!(!cold.authority.live.load(Ordering::Acquire));
}

fn begin(disk: &Disk) -> crate::Result<Arc<Recovery>> {
    Recovery::begin(&disk.path, &disk.installation, &disk.operation, 1)
}
fn retained(handle: &Arc<Recovery>) -> bool {
    registry()
        .lock()
        .unwrap()
        .values()
        .any(|actual| Arc::ptr_eq(actual, handle))
}
fn lock_busy(disk: &Disk) {
    assert!(matches!(
        Store::maintenance_lock(&disk.path, &disk.operation),
        Err(Error::Busy)
    ));
    assert!(matches!(
        Store::maintenance_lock(&disk.path, &disk.flow),
        Err(Error::Busy)
    ));
}
fn connection_identity(handle: &Arc<Recovery>) -> *const rusqlite::Connection {
    let body = handle.body.lock().unwrap();
    std::ptr::from_ref(&body.owner.store.connection)
}
fn no_transaction(handle: &Arc<Recovery>) {
    let body = handle.body.lock().unwrap();
    assert!(body.owner.store.connection.is_autocommit());
    assert!(
        body.owner
            .store
            .integration_cleanup
            .0
            .lock()
            .unwrap()
            .is_none()
    );
    assert!(!body.owner.authority.live.load(Ordering::Acquire));
}
type Business = (
    String,
    String,
    String,
    String,
    String,
    Vec<(String, String, i64, Option<String>)>,
);
fn business(disk: &Disk) -> Business {
    let (definition,input,workspace,status,nodes):(String,String,String,String,String)=disk.api.store.connection.query_row(
        "SELECT definition_snapshot,input,workspace,status,current_node_ids FROM flow_instances WHERE id=?1",[&disk.flow],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    let mut q=disk.api.store.connection.prepare("SELECT id,status,attempt,output_envelope FROM node_instances WHERE flow_instance_id=?1 ORDER BY id").unwrap();
    let rows = q
        .query_map([&disk.flow], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    (definition, input, workspace, status, nodes, rows)
}
fn exactly_one_fence(disk: &Disk, before: &[String]) {
    disk.api.store.verify_chain().unwrap();
    let events = disk.api.store.events(Some(&disk.flow)).unwrap();
    assert_eq!(events.len(), before.len() + 1);
    assert_eq!(
        events[..before.len()]
            .iter()
            .map(|e| e.hash.clone())
            .collect::<Vec<_>>(),
        before
    );
    let event = events.last().unwrap();
    assert_eq!(
        event.event_id,
        format!("{}:controller-quiescing:1", disk.flow)
    );
    assert_eq!(event.kind, "IntegrationDriverQuiescing");
    assert!(event.node_instance_id.is_none());
    assert_eq!(
        event.payload,
        json!({"version":1,"operation_id":disk.operation,"controller_epoch":1,"reason":"detach_driver"})
    );
    let mut q=disk.api.store.connection.prepare("SELECT consumer_id,event_id,seq,status FROM outbox WHERE event_id=?1 ORDER BY consumer_id").unwrap();
    let actual = q
        .query_map([&event.event_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let expected = disk
        .api
        .store
        .connection
        .prepare(
            "SELECT consumer_id FROM outbox_consumers WHERE start_seq<=?1 ORDER BY consumer_id",
        )
        .unwrap()
        .query_map([event.seq], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(!expected.is_empty());
    assert_eq!(actual.len(), expected.len());
    for ((consumer, id, seq, status), expected) in actual.into_iter().zip(expected) {
        assert_eq!(consumer, expected);
        assert_eq!(id, event.event_id);
        assert_eq!(seq, event.seq);
        assert_eq!(status, "pending");
    }
    let current =
        crate::integration::controller_history::read(&disk.api.store.connection, &disk.operation)
            .unwrap();
    assert_eq!(current.phase, ControllerPhase::Quiescing);
    assert_eq!(current.epoch, 1);
    assert_eq!(current.session, disk.creator.session);
}
#[test]
fn independent_cold_fencing_revoked_rights_exact_once_chain_outbox_and_no_business() {
    let mut disk = release(fixture());
    disk.api.revoke_principal(&disk.owner).unwrap();
    assert_eq!(
        disk.api
            .store
            .connection
            .execute(
                "UPDATE integration_sessions SET phase='revoked' WHERE session_id=?1",
                [&disk.creator.session]
            )
            .unwrap(),
        1
    );
    assert!(
        disk.api
            .authenticate(&disk.owner, &disk.credential)
            .is_err()
    );
    let before = hashes(&disk.api, &disk.flow);
    let immutable = business(&disk);
    let handle = begin(&disk).unwrap();
    assert!(!retained(&handle));
    handle.fence().unwrap();
    assert!(retained(&handle));
    no_transaction(&handle);
    lock_busy(&disk);
    exactly_one_fence(&disk, &before);
    assert_eq!(business(&disk), immutable);
    {
        let mut body = handle.body.lock().unwrap();
        assert!(body.confirmed);
        refused_business(&mut body.owner);
    }
    handle.fence().unwrap();
    exactly_one_fence(&disk, &before);
    assert_eq!(business(&disk), immutable);
    assert!(disk.api.inspect(&disk.creator, &disk.operation).is_err());
}
#[test]
fn independent_cold_fencing_unattempted_drop_releases_but_registered_real_handle_persists() {
    let disk = release(fixture());
    let before = hashes(&disk.api, &disk.flow);
    let handle = begin(&disk).unwrap();
    let weak = Arc::downgrade(&handle);
    assert!(!retained(&handle));
    lock_busy(&disk);
    drop(handle);
    assert!(weak.upgrade().is_none());
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
    let handle = begin(&disk).unwrap();
    handle.fence().unwrap();
    let weak = Arc::downgrade(&handle);
    assert!(retained(&handle));
    drop(handle);
    let actual = weak
        .upgrade()
        .expect("registry must retain actual resources after caller drop");
    lock_busy(&disk);
    let same = begin(&disk).unwrap();
    assert!(Arc::ptr_eq(&actual, &same));
    same.fence().unwrap();
    exactly_one_fence(&disk, &before);
    no_transaction(&same);
}
#[test]
fn independent_cold_fencing_three_faults_reconcile_only_original_attempt_and_explicit_retry() {
    for fault in [
        TestFault::AbortBeforeCommit,
        TestFault::LoseObservation,
        TestFault::BlockConfirmation,
    ] {
        let disk = release(fixture());
        let before = hashes(&disk.api, &disk.flow);
        let immutable = business(&disk);
        let handle = begin(&disk).unwrap();
        let original_connection = connection_identity(&handle);
        set_test_fault(fault);
        match fault {
            TestFault::AbortBeforeCommit => {
                assert!(matches!(handle.fence(), Err(Error::Storage)));
                assert_eq!(hashes(&disk.api, &disk.flow), before);
                assert!(retained(&handle));
                no_transaction(&handle);
                lock_busy(&disk);
                {
                    let body = handle.body.lock().unwrap();
                    assert!(body.attempt.is_some());
                    assert!(!body.confirmed);
                }
                assert!(
                    matches!(handle.fence(), Err(Error::Busy)),
                    "proven rollback returns without automatically appending"
                );
                assert_eq!(hashes(&disk.api, &disk.flow), before);
                {
                    let body = handle.body.lock().unwrap();
                    assert!(body.attempt.is_none());
                    assert!(!body.confirmed);
                }
                assert!(!retained(&handle));
                handle.fence().unwrap();
            }
            TestFault::LoseObservation => {
                handle.fence().unwrap();
            }
            TestFault::BlockConfirmation => {
                assert!(matches!(handle.fence(), Err(Error::Busy)));
                no_transaction(&handle);
                lock_busy(&disk);
                assert!(retained(&handle));
                exactly_one_fence(&disk, &before);
                {
                    let body = handle.body.lock().unwrap();
                    assert!(body.attempt.is_some());
                    assert!(!body.confirmed);
                }
                let same = begin(&disk).unwrap();
                assert!(Arc::ptr_eq(&same, &handle));
                same.fence().unwrap();
            }
        }
        assert_eq!(connection_identity(&handle), original_connection);
        no_transaction(&handle);
        assert!(handle.body.lock().unwrap().confirmed);
        exactly_one_fence(&disk, &before);
        assert_eq!(business(&disk), immutable);
        handle.fence().unwrap();
        exactly_one_fence(&disk, &before);
        lock_busy(&disk);
    }
}
#[test]
fn independent_cold_fencing_wrong_target_real_lock_existing_quiescing_and_scope_isolation() {
    let lab = fixture();
    assert!(matches!(
        Recovery::begin(
            lab.api.store.database_path(),
            &lab.creator.installation,
            lab.controller.operation_id(),
            1
        ),
        Err(Error::Busy)
    ));
    let disk = release(lab);
    assert!(Recovery::begin(&disk.path, "installation_foreign", &disk.operation, 1).is_err());
    assert!(Recovery::begin(&disk.path, &disk.installation, &disk.operation, 2).is_err());
    assert!(
        Recovery::begin(
            &disk.path,
            &disk.installation,
            "op_00000000000000000000000000000000",
            1
        )
        .is_err()
    );
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    let lab = fixture();
    lab.controller.control().quarantine().unwrap();
    let disk = release(lab);
    let before = hashes(&disk.api, &disk.flow);
    let immutable = business(&disk);
    let handle = begin(&disk).unwrap();
    handle.fence().unwrap();
    handle.fence().unwrap();
    assert_eq!(hashes(&disk.api, &disk.flow), before);
    assert_eq!(business(&disk), immutable);
    no_transaction(&handle);
    assert!(retained(&handle));
    lock_busy(&disk);
    {
        let mut body = handle.body.lock().unwrap();
        assert!(body.confirmed);
        refused_business(&mut body.owner);
        let event = crate::event::NewEvent {
            event_id: format!("{}:forged-cold-fence", disk.flow),
            flow_instance_id: disk.flow.clone(),
            node_instance_id: None,
            kind: "IntegrationDriverQuiescing".into(),
            payload: json!({"version":1,"operation_id":disk.operation,"controller_epoch":1,"reason":"detach_driver"}),
        };
        assert!(
            body.owner
                .store
                .apply(event, None, |_, _| Ok(false))
                .is_err(),
            "readback cannot mint a generic cleanup write scope"
        );
        assert!(
            body.owner
                .store
                .integration_cleanup
                .0
                .lock()
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(hashes(&disk.api, &disk.flow), before);
    assert_eq!(business(&disk), immutable);
}
