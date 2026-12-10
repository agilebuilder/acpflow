//! Independent actual Plain responsibility routing through retained family locks.
//! Own C1 admission setup; no helper/Runtime/process/native-origin-death claims.
use super::*;
use crate::agent_process::plain_custody::{
    PlainOwner, PlainPrepared, PlainStartedCommitted, ensure_cold_records_confirmed,
    retire_cold_record_with_lease,
};
use crate::integration::cleanup::native_flows_with_lease;

use crate::integration::{
    facade::{Caller, Integration},
    plain_metadata::PlainRequestMetadata,
};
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
    path: std::path::PathBuf,
    _temp: Option<tempfile::TempDir>,
}
fn fixture(marked: bool) -> Lab {
    let task = tempfile::Builder::new()
        .prefix("acpflow-plain-lease-independent-")
        .tempdir()
        .unwrap();
    let base = dunce::canonicalize(task.path()).unwrap();
    let _retained = task.keep();
    eprintln!("PLAIN_LEASE_TASK_ROOT={}", base.display());
    fixture_config(marked, None, None, Some(base))
}
// Copy of the original independent C1 admission setup, without its assertions.
fn fixture_config(
    marked: bool,
    launcher: Option<Asset>,
    runtime: Option<Value>,
    base: Option<std::path::PathBuf>,
) -> Lab {
    let temp = base.is_none().then(|| tempfile::tempdir().unwrap());
    let base = base.unwrap_or_else(|| dunce::canonicalize(temp.as_ref().unwrap().path()).unwrap());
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
                PlainAgentSelection::new(BTreeMap::from([("worker".into(), deployment)])).unwrap(),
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
    let path = api.store.database_path().to_owned();
    Lab {
        path,
        api,
        caller,
        authority,
        operation,
        root,
        node,
        _temp: temp,
    }
}

struct Disk {
    api: Integration,
    installation: String,
    operation: String,
    flow: String,
    path: std::path::PathBuf,
}
fn release(lab: Lab) -> Disk {
    let Lab {
        api,
        authority,
        caller,
        operation,
        root,
        path,
        ..
    } = lab;
    let installation = caller.installation.clone();
    api.store.integration_context.lock().unwrap().take();
    drop(authority);
    Disk {
        api,
        installation,
        operation,
        flow: root,
        path,
    }
}
fn preview(lab: &Lab) -> PlainRequestMetadata {
    lab.api
        .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, NONCE)
        .unwrap()
}
async fn closed() -> Disk {
    let mut lab = fixture(true);
    let metadata = preview(&lab);
    let mut prepared = PlainPrepared::prepare(&lab.path, &metadata).unwrap();
    let receipt = lab
        .api
        .commit_plain_prepared(&lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    let owner = PlainOwner::adopt(&lab.api, &lab.caller, prepared, receipt).unwrap();
    owner.retire_origin(&mut lab.api).await.unwrap();
    let records = lab.api.store.agent_launches(&lab.root).unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].closed && records[0].ready.is_none() && !records[0].authorized);
    drop(owner);
    release(lab)
}
fn open() -> (Disk, PlainPrepared, PlainStartedCommitted) {
    let mut lab = fixture(true);
    let metadata = preview(&lab);
    let mut prepared = PlainPrepared::prepare(&lab.path, &metadata).unwrap();
    let receipt = lab
        .api
        .commit_plain_prepared(&lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    (release(lab), prepared, receipt)
}
fn begin(disk: &Disk) -> Arc<Recovery> {
    Recovery::begin(&disk.path, &disk.installation, &disk.operation, 1).unwrap()
}
fn signature(disk: &Disk) -> String {
    crate::event::encode(&disk.api.store.events(Some(&disk.flow)).unwrap()).unwrap()
}
fn retained(handle: &Arc<Recovery>) -> bool {
    registry()
        .lock()
        .unwrap()
        .values()
        .any(|actual| Arc::ptr_eq(actual, handle))
}
fn busy(disk: &Disk) {
    assert!(matches!(
        Store::maintenance_lock(&disk.path, &disk.operation),
        Err(Error::Busy)
    ));
    assert!(matches!(
        Store::maintenance_lock(&disk.path, &disk.flow),
        Err(Error::Busy)
    ));
}
fn empty_scope(handle: &Arc<Recovery>) {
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
#[tokio::test(flavor = "current_thread")]
async fn independent_plain_lease_actual_closed_record_no_relock_no_new_receipt_and_final_release() {
    let disk = closed().await;
    let recovery = begin(&disk);
    recovery.fence().unwrap();
    let before = signature(&disk);
    let lease_pointer = {
        let body = recovery.body.lock().unwrap();
        Arc::as_ptr(body.owner.lease.as_ref().unwrap())
    };
    {
        let mut body = recovery.body.lock().unwrap();
        let authority = body.owner.authority.clone();
        let lease = body.owner.lease.as_ref().unwrap().clone();
        assert_eq!(
            native_flows_with_lease(&body.owner.store, &authority, &lease).unwrap(),
            vec![disk.flow.clone()]
        );
        retire_cold_record_with_lease(&mut body.owner.store, &authority, &disk.flow, NONCE, &lease)
            .unwrap();
        ensure_cold_records_confirmed(&body.owner.store, &authority).unwrap();
    }
    assert_eq!(signature(&disk), before);
    busy(&disk);
    recovery.recover_plain().unwrap();
    recovery.recover_plain().unwrap();
    empty_scope(&recovery);
    {
        let body = recovery.body.lock().unwrap();
        assert!(body.plain.is_none());
        assert_eq!(
            Arc::as_ptr(body.owner.lease.as_ref().unwrap()),
            lease_pointer
        );
    }
    assert_eq!(signature(&disk), before);
    recovery.finish().unwrap();
    assert!(!retained(&recovery));
    drop(Store::maintenance_lock(&disk.path, &disk.operation).unwrap());
    drop(Store::maintenance_lock(&disk.path, &disk.flow).unwrap());
    disk.api.store.verify_chain().unwrap();
    let records = disk.api.store.agent_launches(&disk.flow).unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].closed);
    let events = disk.api.store.events(Some(&disk.flow)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "AgentLaunchClosed")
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
    assert!(!events.iter().any(|e| matches!(
        e.kind.as_str(),
        "AgentLaunchOwned" | "AgentLaunchAuthorized" | "prompt_dispatch"
    )));
}
#[tokio::test(flavor = "current_thread")]
async fn independent_plain_lease_actual_open_live_creator_keeps_batch_and_blocks_code_detached() {
    let (disk, _prepared, _receipt) = open();
    let recovery = begin(&disk);
    recovery.fence().unwrap();
    let before = signature(&disk);
    assert!(matches!(recovery.recover_plain(), Err(Error::Busy)));
    empty_scope(&recovery);
    busy(&disk);
    {
        let body = recovery.body.lock().unwrap();
        let batch = body.plain.as_ref().unwrap();
        assert_eq!(batch.items, vec![(disk.flow.clone(), NONCE.to_owned())]);
        assert_eq!(batch.cursor, 0);
    }
    assert!(matches!(recovery.recover_code(), Err(Error::Busy)));
    assert!(matches!(recovery.finish(), Err(Error::Busy)));
    assert_eq!(signature(&disk), before);
    assert!(retained(&recovery));
    let weak = Arc::downgrade(&recovery);
    drop(recovery);
    let actual = weak
        .upgrade()
        .expect("pending plain family must retain actual owner");
    let same = begin(&disk);
    assert!(Arc::ptr_eq(&same, &actual));
    busy(&disk);
    assert!(matches!(same.recover_plain(), Err(Error::Busy)));
    assert!(matches!(same.finish(), Err(Error::Busy)));
    assert_eq!(signature(&disk), before);
    disk.api.store.verify_chain().unwrap();
    let record = disk.api.store.agent_launches(&disk.flow).unwrap().remove(0);
    assert!(!record.closed && record.ready.is_none());
    assert!(
        !disk
            .api
            .store
            .events(Some(&disk.flow))
            .unwrap()
            .iter()
            .any(|e| e.kind == "IntegrationDriverDetached")
    );
}
#[tokio::test(flavor = "current_thread")]
async fn independent_plain_lease_wrong_actual_owner_lease_context_and_record_targets_refuse() {
    let a = closed().await;
    let b = closed().await;
    let ra = begin(&a);
    let rb = begin(&b);
    ra.fence().unwrap();
    rb.fence().unwrap();
    let before_a = signature(&a);
    let before_b = signature(&b);
    {
        let mut ba = ra.body.lock().unwrap();
        let bb = rb.body.lock().unwrap();
        let aa = ba.owner.authority.clone();
        let ab = bb.owner.authority.clone();
        let la = ba.owner.lease.as_ref().unwrap().clone();
        let lb = bb.owner.lease.as_ref().unwrap().clone();
        assert!(native_flows_with_lease(&ba.owner.store, &aa, &lb).is_err());
        assert!(
            retire_cold_record_with_lease(&mut ba.owner.store, &aa, &a.flow, NONCE, &lb).is_err()
        );
        assert!(
            retire_cold_record_with_lease(&mut ba.owner.store, &ab, &a.flow, NONCE, &la).is_err()
        );
        *ba.owner.store.integration_context.lock().unwrap() = Some(ab);
        assert!(native_flows_with_lease(&ba.owner.store, &aa, &la).is_err());
        assert!(
            retire_cold_record_with_lease(&mut ba.owner.store, &aa, &a.flow, NONCE, &la).is_err()
        );
        *ba.owner.store.integration_context.lock().unwrap() = Some(aa.clone());
        assert!(
            retire_cold_record_with_lease(&mut ba.owner.store, &aa, &b.flow, NONCE, &la).is_err()
        );
        assert!(
            retire_cold_record_with_lease(
                &mut ba.owner.store,
                &aa,
                &a.flow,
                "11234567-89ab-cdef-0123-456789abcdef",
                &la
            )
            .is_err()
        );
        retire_cold_record_with_lease(&mut ba.owner.store, &aa, &a.flow, NONCE, &la).unwrap();
    }
    assert_eq!(signature(&a), before_a);
    assert_eq!(signature(&b), before_b);
    empty_scope(&ra);
    empty_scope(&rb);
    ra.recover_plain().unwrap();
    rb.recover_plain().unwrap();
    ra.finish().unwrap();
    rb.finish().unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn independent_plain_lease_unfenced_and_actual_legacy_unmarked_family_refuse() {
    let disk = release(fixture(false));
    let recovery = begin(&disk);
    let before = signature(&disk);
    assert!(matches!(recovery.recover_plain(), Err(Error::Transition)));
    assert_eq!(signature(&disk), before);
    recovery.fence().unwrap();
    let before = signature(&disk);
    {
        let body = recovery.body.lock().unwrap();
        let lease = body.owner.lease.as_ref().unwrap();
        assert!(native_flows_with_lease(&body.owner.store, &body.owner.authority, lease).is_err());
        assert!(
            body.owner
                .store
                .agent_launches(&disk.flow)
                .unwrap()
                .is_empty()
        );
    }
    assert!(recovery.recover_plain().is_err());
    assert!(recovery.finish().is_err());
    busy(&disk);
    empty_scope(&recovery);
    assert_eq!(signature(&disk), before);
    assert!(retained(&recovery));
    assert!(
        !disk
            .api
            .store
            .events(Some(&disk.flow))
            .unwrap()
            .iter()
            .any(|e| e.kind == "IntegrationDriverDetached")
    );
}
