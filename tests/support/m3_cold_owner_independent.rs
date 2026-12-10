//! Independent private cold cleanup owner tests, v0.13/v0.14.1.
//! Copied independent Approval admission setup, new assertions only.
//! Real file locks and lifecycle APIs; no helper/Runtime/Code/model/process/sleep.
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
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn fixture() -> Lab {
    fixture_format(true)
}
fn fixture_format(guard2: bool) -> Lab {
    let temp = tempfile::Builder::new()
        .prefix("acpflow-cold-owner-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let _retained = temp.keep();
    eprintln!("COLD_OWNER_TASK_ROOT={}", root.display());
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
fn prepare(disk: &Disk) -> crate::Result<ColdOwner> {
    ColdOwner::prepare(&disk.path, &disk.installation, &disk.operation, 1)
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
#[test]
fn independent_cold_owner_actual_operation_family_competition_and_drop_release() {
    let lab = fixture();
    let path = lab.api.store.database_path();
    assert!(matches!(
        ColdOwner::prepare(
            path,
            &lab.creator.installation,
            lab.controller.operation_id(),
            1
        ),
        Err(Error::Busy)
    ));
    let disk = release(lab);
    let before = hashes(&disk.api, &disk.flow);
    {
        let family_lock = Store::maintenance_lock(&disk.path, &disk.flow).unwrap();
        assert!(matches!(prepare(&disk), Err(Error::Busy)));
        // A failed constructor may not leak the earlier operation lock.
        drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
        drop(family_lock);
    }
    let mut cold = prepare(&disk).unwrap();
    cold.check().unwrap();
    assert_eq!(cold.identity.installation, disk.installation);
    assert_eq!(cold.identity.operation, disk.operation);
    assert_eq!(cold.identity.flow, disk.flow);
    assert_eq!(cold.identity.session, disk.creator.session);
    assert_eq!(cold.identity.principal, disk.owner);
    assert_eq!(cold.identity.epoch, 1);
    assert_eq!(cold.identity.phase, ControllerPhase::Active);
    assert_eq!(cold.identity.tips.len(), 1);
    assert_eq!(cold.identity.tips[0].0, disk.flow);
    let tip = disk
        .api
        .store
        .events(Some(&disk.flow))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(cold.identity.tips[0].1, tip.seq);
    assert_eq!(cold.identity.tips[0].2, tip.hash);
    assert_eq!(cold.locks.len(), 1);
    assert!(matches!(
        Store::maintenance_lock(&disk.path, &disk.operation),
        Err(Error::Busy)
    ));
    assert!(matches!(
        Store::maintenance_lock(&disk.path, &disk.flow),
        Err(Error::Busy)
    ));
    assert!(matches!(prepare(&disk), Err(Error::Busy)));
    refused_business(&mut cold);
    cold.check().unwrap();
    assert_eq!(hashes(&disk.api, &disk.flow), before);
    drop(cold);
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
    let again = prepare(&disk).unwrap();
    again.check().unwrap();
    drop(again);
    assert_eq!(hashes(&disk.api, &disk.flow), before);
}
#[test]
fn independent_cold_owner_revoked_principal_session_never_grants_business_rights() {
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
    assert!(disk.api.inspect(&disk.creator, &disk.operation).is_err());
    let before = hashes(&disk.api, &disk.flow);
    let mut cold = prepare(&disk).unwrap();
    cold.check().unwrap();
    assert_eq!(cold.authority.session, disk.creator.session);
    assert_eq!(cold.authority.epoch, 1);
    refused_business(&mut cold);
    assert_eq!(hashes(&disk.api, &disk.flow), before);
    cold.check().unwrap();
    drop(cold);
    assert!(disk.api.inspect(&disk.creator, &disk.operation).is_err());
}
#[test]
fn independent_cold_owner_wrong_identity_guard_and_projection_refuse_without_leaked_locks() {
    let disk = release(fixture());
    for epoch in [0, 2, u64::MAX] {
        assert!(
            ColdOwner::prepare(&disk.path, &disk.installation, &disk.operation, epoch).is_err()
        );
    }
    assert!(ColdOwner::prepare(&disk.path, "installation_foreign", &disk.operation, 1).is_err());
    assert!(
        ColdOwner::prepare(
            &disk.path,
            &disk.installation,
            "op_00000000000000000000000000000000",
            1
        )
        .is_err()
    );
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
    let cold = prepare(&disk).unwrap();
    cold.check().unwrap();
    // Negative corruption only: no positive acquisition/cleanup is forged.
    assert_eq!(
        disk.api
            .store
            .connection
            .execute(
                "UPDATE integration_controllers SET epoch=2 WHERE operation_id=?1",
                [&disk.operation]
            )
            .unwrap(),
        1
    );
    assert!(cold.check().is_err());
    drop(cold);
    assert!(prepare(&disk).is_err());
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
    let guard1 = release(fixture_format(false));
    assert_eq!(
        crate::integration::guard::version(&guard1.api.store.connection).unwrap(),
        1
    );
    assert!(prepare(&guard1).is_err());
    drop(Store::maintenance_lock(&guard1.path, &guard1.operation).unwrap());
    drop(Store::maintenance_lock(&guard1.path, &guard1.flow).unwrap());
}
#[test]
fn independent_cold_owner_real_quiescing_allowed_but_typed_detached_refused() {
    let lab = fixture();
    lab.controller.control().quarantine().unwrap();
    let disk = release(lab);
    assert_eq!(
        crate::integration::controller_history::read(&disk.api.store.connection, &disk.operation)
            .unwrap()
            .phase,
        ControllerPhase::Quiescing
    );
    let mut cold = prepare(&disk).unwrap();
    cold.check().unwrap();
    assert_eq!(cold.identity.phase, ControllerPhase::Quiescing);
    refused_business(&mut cold);
    drop(cold);
    runtime().block_on(async {
        let mut lab = fixture();
        let engine = lab
            .controller
            .make_engine(Arc::new(|_| Ok(())), None)
            .unwrap();
        lab.controller
            .control()
            .detach_owned_checkpoint(engine.clone())
            .await
            .unwrap();
        assert_eq!(
            crate::integration::controller_history::read(
                &lab.api.store.connection,
                lab.controller.operation_id()
            )
            .unwrap()
            .phase,
            ControllerPhase::Detached
        );
        drop(engine);
        let disk = release(lab);
        assert!(prepare(&disk).is_err());
        drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
        drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
    });
}
