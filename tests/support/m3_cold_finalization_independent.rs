//! Independent complete-family cold finalization and current acquisition tests.
//! Own prior Approval admission setup, new assertions; no external process.
use super::super::{Recovery, registry};
use super::*;
use crate::integration::cleanup::{DetachCommitFault, detach_commit_fault};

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
        .prefix("acpflow-cold-finalization-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let _retained = temp.keep();
    eprintln!("COLD_FINALIZATION_TASK_ROOT={}", root.display());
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

mod actual_open {

    use crate::integration::facade::{Caller, Integration};
    use crate::store::{self, Store};
    use crate::{
        agent_process::plain_model::{Asset, Deployment},
        definition::LoadedDefinition,
        integration::{admission, facade::Bundle, guard, native::PlainAgentSelection, upgrade},
    };
    use serde_json::{Value, json};
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex, atomic::AtomicBool},
    };

    const NONCE: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const WORKFLOW: &str = "independent_plain_db";

    struct Lab {
        api: Integration,
        caller: Caller,
        authority: Arc<guard::Authority>,
        operation: String,
        root: String,
        node: String,
        _temp: Option<tempfile::TempDir>,
    }
    pub(super) fn open_started() -> (
        Integration,
        String,
        String,
        String,
        crate::agent_process::plain_custody::PlainPrepared,
        crate::agent_process::plain_custody::PlainStartedCommitted,
    ) {
        use crate::agent_process::plain_custody::PlainPrepared;
        let task = tempfile::Builder::new()
            .prefix("acpflow-cold-finalization-open-")
            .tempdir()
            .unwrap();
        let base = dunce::canonicalize(task.path()).unwrap();
        let _retained = task.keep();
        eprintln!("COLD_FINALIZATION_TASK_ROOT={}", base.display());
        let mut lab = fixture_config(true, None, None, Some(base));
        let metadata = lab
            .api
            .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, NONCE)
            .unwrap();
        let mut prepared =
            PlainPrepared::prepare(lab.api.store.database_path(), &metadata).unwrap();
        let receipt = lab
            .api
            .commit_plain_prepared(&lab.caller, &mut prepared)
            .unwrap()
            .unwrap();
        assert_eq!(lab.api.store.agent_launches(&lab.root).unwrap().len(), 1);
        assert!(!lab.api.store.agent_launches(&lab.root).unwrap()[0].closed);
        let installation = lab.caller.installation.clone();
        let operation = lab.operation.clone();
        let flow = lab.root.clone();
        lab.api.store.integration_context.lock().unwrap().take();
        drop(lab.authority);
        (lab.api, installation, operation, flow, prepared, receipt)
    }
    // Copy of the original independent C1 admission setup, without its assertions.
    fn fixture_config(
        marked: bool,
        launcher: Option<Asset>,
        runtime: Option<Value>,
        base: Option<std::path::PathBuf>,
    ) -> Lab {
        let temp = base.is_none().then(|| tempfile::tempdir().unwrap());
        let base =
            base.unwrap_or_else(|| dunce::canonicalize(temp.as_ref().unwrap().path()).unwrap());
        let workspace = base.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let path = base.join("flow.json");
        std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"plain_db_definition","contract_version":"1"},
        "runtimes":{"peer":runtime.unwrap_or_else(|| json!({"command":"synthetic-never-executed","args":["--metadata-only"],"idle_ttl":"17s"}))},
        "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval",
           "workdir_policy":{"deny":["^private/"]},"input":{"template":"public-metadata"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"entry","from":"start","to":"worker"},{"id":"done","from":"worker","to":"end"}]
    })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let db = base.join("ordinary.db");
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        let backup = base.join("protected-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
            2
        );
        let mut api = Integration::open(&db).unwrap();
        if marked {
            let launcher = launcher.unwrap_or_else(|| Asset {
                path: if cfg!(windows) {
                    "C:/Synthetic/absent-plain-db.exe".into()
                } else {
                    "/synthetic/absent-plain-db".into()
                },
                sha256: "d".repeat(64),
                bytes: 37,
            });
            let deployment = if cfg!(windows) {
                Deployment::WindowsJob { launcher }
            } else {
                Deployment::LinuxCgroup {
                    launcher,
                    cgroup_root: "/sys/fs/cgroup/synthetic-plain-db".into(),
                }
            };
            api = api
                .with_plain_agent_selection(
                    PlainAgentSelection::new(BTreeMap::from([("worker".into(), deployment)]))
                        .unwrap(),
                )
                .unwrap();
        }
        let revision = api
            .register_workflow(WORKFLOW, &definition, &workspace)
            .unwrap();
        let bundle = Bundle::read(&api.store.connection, WORKFLOW, &revision).unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
        let root = format!("f_{}", uuid::Uuid::new_v4().simple());
        let node = store::node_instance_id(&root, "worker");
        let authority = Arc::new(guard::Authority {
            installation: caller.installation.clone(),
            principal: caller.principal.clone(),
            session: caller.session.clone(),
            operation: operation.clone(),
            flow: root.clone(),
            epoch: 1,
            live: AtomicBool::new(true),
            tool_permissions: false,
            questions: false,
            callback_gate: Mutex::new(()),
            lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
        });
        let input = json!({"public":true});
        let fingerprint = admission::fingerprint(
            WORKFLOW,
            &bundle,
            &input,
            &caller.principal,
            "metadata-fixture",
        )
        .unwrap();
        let admission = admission::Admission {
            catalog: &bundle.definition,
            caller: &caller,
            workflow: WORKFLOW,
            revision: &revision,
            key: "metadata-fixture",
            fingerprint: &fingerprint,
            authority: &authority,
            conversation: None,
        };
        *api.store.integration_context.lock().unwrap() = Some(authority.clone());
        assert!(
            api.store
                .create_integration_flow(
                    &root,
                    &definition,
                    &input,
                    &bundle.workspace,
                    bundle.definition.execution_policy.clone().unwrap(),
                    &admission
                )
                .unwrap()
                .inserted
        );
        api.store.start_node(&node, "public-metadata").unwrap();
        Lab {
            api,
            caller,
            authority,
            operation,
            root,
            node,
            _temp: temp,
        }
    }
}

fn begin(disk: &Disk) -> Arc<Recovery> {
    Recovery::begin(&disk.path, &disk.installation, &disk.operation, 1).unwrap()
}
fn hashes(disk: &Disk) -> Vec<String> {
    disk.api
        .store
        .events(Some(&disk.flow))
        .unwrap()
        .into_iter()
        .map(|e| e.hash)
        .collect()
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
fn lock_free(disk: &Disk) {
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
}
fn connection(handle: &Arc<Recovery>) -> *const rusqlite::Connection {
    let body = handle.body.lock().unwrap();
    std::ptr::from_ref(&body.owner.store.connection)
}
fn clean_connection(handle: &Arc<Recovery>) {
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
fn one_detached(disk: &Disk, before: &[String]) {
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
    assert_eq!(event.kind, "IntegrationDriverDetached");
    assert_eq!(event.event_id, format!("{}:controller-closed:1", disk.flow));
    assert!(event.node_instance_id.is_none());
    assert_eq!(
        event.payload,
        json!({"version":1,"operation_id":disk.operation,"controller_epoch":1,"reason":"detach_driver"})
    );
    let current =
        crate::integration::controller_history::read(&disk.api.store.connection, &disk.operation)
            .unwrap();
    assert_eq!(current.phase, ControllerPhase::Detached);
    assert_eq!(current.epoch, 1);
    assert_eq!(current.session, disk.creator.session);
    assert!(!events.iter().any(|e| e.kind == "SecretPinsReleased"));
}
#[test]
fn independent_cold_finalization_actual_approval_cold_detach_fresh_acquire_explicit_continue() {
    runtime().block_on(async {
        let mut lab=fixture();
        let engine=lab.controller.make_engine(Arc::new(|_|Ok(())),None).unwrap();
        assert_eq!(engine.drive(lab.controller.flow_id()).await.unwrap().status,crate::state::FlowStatus::WaitingHuman);
        // Drop the actual Engine and Controller; no StoppedDriver is produced.
        drop(engine);let mut disk=release(lab);
        let handle=begin(&disk);handle.fence().unwrap();let before=hashes(&disk);
        let previous=disk.api.store.flow(&disk.flow).unwrap().status;
        handle.finish().unwrap();one_detached(&disk,&before);lock_free(&disk);assert!(!retained(&handle));
        assert_eq!(disk.api.store.flow(&disk.flow).unwrap().status,previous);
        assert!(disk.api.store.flow_output(&disk.flow).unwrap().is_none());
        let after=hashes(&disk);handle.finish().unwrap();assert_eq!(hashes(&disk),after);
        let fresh=disk.api.authenticate(&disk.owner,&disk.credential).unwrap();assert_ne!(fresh.session,disk.creator.session);
        let command=request(json!({"v":1,"action":"attach","operationId":disk.operation,"controllerEpoch":1}));
        let acquired=disk.api.begin_detached_acquisition(&fresh,&command).unwrap().confirm(&fresh).unwrap();
        assert_eq!(acquired.epoch(),2);
        let mut live=acquired.into_live(&fresh,Arc::new(|_|Ok(())),None).unwrap();
        let requests=disk.api.approvals(&fresh,&disk.operation).unwrap();assert_eq!(requests.len(),1);
        let decision=request(json!({"v":1,"action":"decide","operationId":disk.operation,"controllerEpoch":2,
            "requestId":requests[0].request_id,"generation":requests[0].generation,"decision":"approve"}));
        assert!(live.control().decide(&disk.creator,&decision).is_err());
        live.control().decide(&fresh,&decision).unwrap();
        assert!(disk.api.store.flow_output(&disk.flow).unwrap().is_none());
        live.continue_operation(&fresh,&request(json!({"v":1,"action":"continue","operationId":disk.operation,"controllerEpoch":2}))).await.unwrap();
        assert_eq!(disk.api.store.flow(&disk.flow).unwrap().status,crate::state::FlowStatus::Succeeded);
        assert_eq!(disk.api.store.flow_output(&disk.flow).unwrap().unwrap().structured["approved"],true);
        disk.api.store.verify_chain().unwrap();
        let events=disk.api.store.events(Some(&disk.flow)).unwrap();
        for kind in ["HumanRequested","HumanInput","FlowOutputsEvaluated"] {assert_eq!(events.iter().filter(|e|e.kind==kind).count(),1);}
        assert!(!events.iter().any(|e|matches!(e.kind.as_str(),"AgentLaunchStarted"|"prompt_dispatch")));
    });
}
#[test]
fn independent_cold_finalization_three_faults_retain_proof_original_connection_until_exact_confirmation()
 {
    for fault in [
        DetachCommitFault::AbortBeforeCommit,
        DetachCommitFault::LoseObservation,
        DetachCommitFault::BlockConfirmation,
    ] {
        let disk = release(fixture());
        let handle = begin(&disk);
        handle.fence().unwrap();
        let before = hashes(&disk);
        let original = connection(&handle);
        detach_commit_fault(fault);
        let actual = match fault {
            DetachCommitFault::AbortBeforeCommit => {
                assert!(matches!(handle.finish(), Err(Error::Storage)));
                assert_eq!(hashes(&disk), before);
                clean_connection(&handle);
                lock_busy(&disk);
                assert!(retained(&handle));
                {
                    let body = handle.body.lock().unwrap();
                    let p = body.finalization.as_ref().unwrap();
                    assert!(p.receipt.is_some() && !p.done);
                    assert!(Arc::ptr_eq(&p.proof.authority, &body.owner.authority));
                    assert_eq!(p.proof.ids, vec![disk.flow.clone()]);
                }
                assert!(matches!(handle.finish(), Err(Error::Busy)));
                assert_eq!(hashes(&disk), before);
                {
                    let body = handle.body.lock().unwrap();
                    let p = body.finalization.as_ref().unwrap();
                    assert!(p.receipt.is_none() && !p.done);
                }
                assert!(retained(&handle));
                lock_busy(&disk);
                handle.finish().unwrap();
                handle
            }
            DetachCommitFault::LoseObservation => {
                handle.finish().unwrap();
                handle
            }
            DetachCommitFault::BlockConfirmation => {
                assert!(matches!(handle.finish(), Err(Error::Busy)));
                one_detached(&disk, &before);
                clean_connection(&handle);
                lock_busy(&disk);
                assert!(retained(&handle));
                {
                    let body = handle.body.lock().unwrap();
                    let p = body.finalization.as_ref().unwrap();
                    assert!(p.receipt.is_some() && !p.done);
                }
                let weak = Arc::downgrade(&handle);
                drop(handle);
                let retained_actual = weak
                    .upgrade()
                    .expect("unknown final commit must retain actual resources");
                let same = begin(&disk);
                assert!(Arc::ptr_eq(&same, &retained_actual));
                same.finish().unwrap();
                same
            }
        };
        assert_eq!(connection(&actual), original);
        clean_connection(&actual);
        assert!(
            actual
                .body
                .lock()
                .unwrap()
                .finalization
                .as_ref()
                .unwrap()
                .done
        );
        assert!(
            actual
                .body
                .lock()
                .unwrap()
                .owner
                .authority
                .lock
                .lock()
                .unwrap()
                .is_none()
        );
        assert!(actual.body.lock().unwrap().owner.locks.is_empty());
        assert!(!retained(&actual));
        lock_free(&disk);
        one_detached(&disk, &before);
        actual.finish().unwrap();
        one_detached(&disk, &before);
    }
}
#[test]
fn independent_cold_finalization_requires_fence_refuses_wrong_target_and_existing_detached() {
    let disk = release(fixture());
    let handle = begin(&disk);
    let initial = hashes(&disk);
    assert!(matches!(handle.finish(), Err(Error::Transition)));
    assert_eq!(hashes(&disk), initial);
    assert!(!retained(&handle));
    lock_busy(&disk);
    handle.fence().unwrap();
    let before = hashes(&disk);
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
    handle.finish().unwrap();
    one_detached(&disk, &before);
    lock_free(&disk);
    assert!(Recovery::begin(&disk.path, &disk.installation, &disk.operation, 1).is_err());
    let after = hashes(&disk);
    {
        let mut body = handle.body.lock().unwrap();
        let node = crate::store::node_instance_id(&disk.flow, "human");
        assert!(
            body.owner
                .store
                .start_node(&node, "forbidden-after-cold-detach")
                .is_err()
        );
        assert!(!body.owner.authority.live.load(Ordering::Acquire));
    }
    handle.finish().unwrap();
    assert_eq!(hashes(&disk), after);
}
#[test]
fn independent_cold_finalization_revoked_cleanup_only_and_actual_open_started_obligation_refuses() {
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
    let handle = begin(&disk);
    handle.fence().unwrap();
    let before = hashes(&disk);
    handle.finish().unwrap();
    one_detached(&disk, &before);
    lock_free(&disk);
    assert!(disk.api.inspect(&disk.creator, &disk.operation).is_err());
    assert!(
        disk.api
            .authenticate(&disk.owner, &disk.credential)
            .is_err()
    );
    let (api, installation, operation, flow, _prepared, _receipt) = actual_open::open_started();
    let path = api.store.database_path().to_owned();
    let recovery = Recovery::begin(&path, &installation, &operation, 1).unwrap();
    recovery.fence().unwrap();
    let before = api
        .store
        .events(Some(&flow))
        .unwrap()
        .into_iter()
        .map(|e| e.hash)
        .collect::<Vec<_>>();
    assert!(
        matches!(recovery.finish(), Err(Error::Busy)),
        "actual unclosed Started must prevent a complete-family proof"
    );
    assert!(retained(&recovery));
    assert!(recovery.body.lock().unwrap().finalization.is_none());
    clean_connection(&recovery);
    assert!(matches!(
        Store::maintenance_lock(&path, &operation),
        Err(Error::Busy)
    ));
    assert!(matches!(
        Store::maintenance_lock(&path, &flow),
        Err(Error::Busy)
    ));
    assert_eq!(
        api.store
            .events(Some(&flow))
            .unwrap()
            .into_iter()
            .map(|e| e.hash)
            .collect::<Vec<_>>(),
        before
    );
    let records = api.store.agent_launches(&flow).unwrap();
    assert_eq!(records.len(), 1);
    assert!(!records[0].closed);
    assert!(records[0].ready.is_none());
    assert!(
        !api.store
            .events(Some(&flow))
            .unwrap()
            .iter()
            .any(|e| e.kind == "IntegrationDriverDetached")
    );
}
