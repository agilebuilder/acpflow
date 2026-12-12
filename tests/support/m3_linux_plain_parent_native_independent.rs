//! Independent Linux PRIVATE owner/native fixture: real guarded admission,
//! held-image helper, actual typed native witnesses, IO leases and retirement.
//! This is not a public Controller/Host/Engine/model/Detached qualification.
#![cfg(all(test, target_os = "linux", feature = "integration"))]

use super::*;
use crate::{
    agent_process::{
        credential,
        journal::{self, LaunchRecord},
        plain_model::{Asset, Deployment},
    },
    definition::LoadedDefinition,
    integration::{
        admission,
        control::Control as BusinessControl,
        facade::{Bundle, Caller, Integration},
        guard,
        native::PlainAgentSelection,
        request::{Command, Request},
        upgrade,
    },
    store::{self, Store},
};
use futures_util::FutureExt;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    os::unix::fs::{MetadataExt, PermissionsExt},
    panic::{AssertUnwindSafe, resume_unwind},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WORKFLOW: &str = "linux_private_plain_owner";
const EXPECTED_INPUT: &[u8; 12] = b"independent!";
const EXPECTED_OUTPUT: &[u8; 12] = b"stdio-reply!";
type Check<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

struct Lab {
    api: Integration,
    caller: Caller,
    authority: Arc<guard::Authority>,
    operation: String,
    flow: String,
    node: String,
    nonce: String,
    root: PathBuf,
}

fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed fixture setting missing"));
    assert!(path.is_absolute());
    path.canonicalize().unwrap()
}

fn private_directory(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn fixture(label: &str, mode: &str) -> Lab {
    assert_eq!(unsafe { libc::getuid() }, 1000);
    assert_eq!(unsafe { libc::geteuid() }, 1000);
    assert_eq!(unsafe { libc::getgid() }, 1000);
    assert_eq!(unsafe { libc::getegid() }, 1000);
    let parent = setting("M3_LINUX_PRIVATE_ROOT");
    let metadata = parent.symlink_metadata().unwrap();
    assert!(metadata.is_dir() && metadata.uid() == 1000 && metadata.mode() & 0o077 == 0);
    let root = parent.join(format!(
        "plain-owner-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    private_directory(&root);
    // Keep task files on every outcome. The pre-existing dedicated index is
    // written before catalog/admission/native preparation, never auto-deleted.
    let index = setting("M3_LINUX_ROOT_INDEX");
    std::fs::write(
        index.join(format!(
            "{}.json",
            root.file_name().unwrap().to_str().unwrap()
        )),
        serde_json::to_vec(&json!({"root":root,"case":label})).unwrap(),
    )
    .unwrap();
    eprintln!("LINUX_PLAIN_OWNER_TASK_ROOT={}", root.display());
    let workspace = root.join("workspace");
    let backup = root.join("backup");
    private_directory(&workspace);
    private_directory(&backup);
    let launcher = root.join("selected-launcher");
    std::fs::copy(setting("M3_LINUX_LAUNCHER"), &launcher).unwrap();
    assert_ne!(launcher.metadata().unwrap().mode() & 0o111, 0);
    let bytes = std::fs::read(&launcher).unwrap();
    let asset = Asset {
        path: launcher.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    let peer = setting("M3_LINUX_PLAIN_IO_PEER");
    assert!(peer.is_file());
    let cgroup = setting("M3_LINUX_CGROUP_ROOT");
    let path = root.join("workflow.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&json!({
            "acpflow_version":"1",
            "flow":{"id":"linux_private_plain","contract_version":"1"},
            "runtimes":{"peer":{"command":peer,"args":[mode,root],"idle_ttl":"17s"}},
            "nodes":[{
                "id":"agent","type":"agent","runtime":"peer",
                "permission":"require_approval",
                "workdir_policy":{"deny":["^private/"]},
                "input":{"template":"public-linux-core"},
                "output_contract":{"structured":"none"}
            }],
            "edges":[
                {"id":"enter","from":"start","to":"agent"},
                {"id":"leave","from":"agent","to":"end"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&path).unwrap();
    let database = root.join("engine.db");
    drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
    assert_eq!(
        upgrade::guard2(&database, &backup.join("before.db")).unwrap(),
        2
    );
    let mut api = Integration::open(&database)
        .unwrap()
        .with_plain_agent_selection(
            PlainAgentSelection::new(BTreeMap::from([(
                "agent".into(),
                Deployment::LinuxCgroup {
                    launcher: asset,
                    cgroup_root: cgroup.to_str().unwrap().into(),
                },
            )]))
            .unwrap(),
        )
        .unwrap();
    let revision = api
        .register_workflow(WORKFLOW, &definition, &workspace)
        .unwrap();
    let bundle = Bundle::read(&api.store.connection, WORKFLOW, &revision).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
    let flow = format!("f_{}", uuid::Uuid::new_v4().simple());
    let node = store::node_instance_id(&flow, "agent");
    // Explicit controlled PRIVATE fixture, not a public Start capability.
    // Identity comes only from actual authentication; the actual operation OS
    // lock is held continuously. The catalog's permission is RequireApproval,
    // with neither automatic tool permission nor question support.
    let authority = Arc::new(guard::Authority {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        operation: operation.clone(),
        flow: flow.clone(),
        epoch: 1,
        live: AtomicBool::new(true),
        tool_permissions: false,
        questions: false,
        callback_gate: Mutex::new(()),
        lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
    });
    let input = json!({"public":true});
    let fingerprint =
        admission::fingerprint(WORKFLOW, &bundle, &input, &caller.principal, label).unwrap();
    let admission = admission::Admission {
        catalog: &bundle.definition,
        caller: &caller,
        workflow: WORKFLOW,
        revision: &revision,
        key: label,
        fingerprint: &fingerprint,
        authority: &authority,
        conversation: None,
    };
    *api.store.integration_context.lock().unwrap() = Some(authority.clone());
    assert!(
        api.store
            .create_integration_flow(
                &flow,
                &definition,
                &input,
                &bundle.workspace,
                bundle.definition.execution_policy.clone().unwrap(),
                &admission,
            )
            .unwrap()
            .inserted
    );
    api.store.start_node(&node, "public-linux-core").unwrap();
    Lab {
        api,
        caller,
        authority,
        operation,
        flow,
        node,
        nonce: uuid::Uuid::new_v4().to_string(),
        root,
    }
}

fn record(lab: &Lab) -> LaunchRecord {
    let reader = Store::open_read_only(lab.api.store.database_path()).unwrap();
    reader.verify_chain().unwrap();
    let records = reader.agent_launches(&lab.flow).unwrap();
    assert_eq!(records.len(), 1);
    let record = records.into_iter().next().unwrap();
    assert_eq!(record.nonce, lab.nonce);
    assert_eq!(record.birth_node_id, lab.node);
    assert_eq!(record.purpose, record.origin().purpose);
    record
}

fn event_count(lab: &Lab, kind: &str) -> usize {
    lab.api
        .store
        .events(Some(&lab.flow))
        .unwrap()
        .iter()
        .filter(|e| e.kind == kind)
        .count()
}

fn held_owner(lab: &Lab) -> Arc<PlainOwner> {
    let owners = PlainOwner::retained(&lab.api).unwrap();
    assert_eq!(owners.len(), 1);
    assert!(Arc::ptr_eq(&owners[0].0.authority, &lab.authority));
    assert_eq!(owners[0].request().nonce, lab.nonce);
    owners.into_iter().next().unwrap()
}

fn credential_path(owner: &PlainOwner) -> PathBuf {
    PathBuf::from(&owner.0.origin.0.linux.as_ref().unwrap().credential_path)
}

fn vacancy_is_busy(owner: &PlainOwner) {
    assert!(matches!(
        credential::vacant_path(&credential_path(owner), &owner.0.origin.0.credential),
        Err(Error::Busy)
    ));
}

fn assert_closed(lab: &Lab, owner: &PlainOwner, ready: bool, authorized: bool) {
    let value = record(lab);
    assert!(value.closed && !value.revoked);
    assert_eq!(value.authorized, authorized);
    assert_eq!(value.ready.is_some(), ready);
    assert!(!lab.authority.live.load(Ordering::Acquire));
    assert!(lab.authority.lock.lock().unwrap().is_some());
    assert!(PlainOwner::retained(&lab.api).unwrap().is_empty());
    assert!(Scope::registered(&lab.nonce).unwrap().is_none());
    assert!(matches!(owner.scope().enter(), Err(Error::AgentCancelled)));
    let resources = owner.0.resources.lock().unwrap();
    assert!(resources.closed && resources.io.is_none() && resources.launcher.is_none());
    assert!(resources.proof.is_none() && resources.credential.is_none());
    drop(resources);
    let vacancy =
        credential::vacant_path(&credential_path(owner), &owner.0.origin.0.credential).unwrap();
    assert_eq!(
        credential::identity(&vacancy.file).unwrap(),
        owner.0.origin.0.credential
    );
    let events = lab.api.store.events(Some(&lab.flow)).unwrap();
    for (kind, expected) in [
        ("AgentLaunchStarted", 1),
        ("AgentLaunchOwned", usize::from(ready)),
        ("AgentLaunchAuthorized", usize::from(authorized)),
        ("AgentLaunchClosed", 1),
        ("IntegrationDriverDetached", 0),
    ] {
        assert_eq!(
            events.iter().filter(|event| event.kind == kind).count(),
            expected,
            "{kind}"
        );
    }
    let quiescing = events
        .iter()
        .position(|e| e.kind == "IntegrationDriverQuiescing")
        .unwrap();
    let closed = events
        .iter()
        .position(|e| e.kind == "AgentLaunchClosed")
        .unwrap();
    assert!(quiescing < closed);
    assert_eq!(
        events[closed].payload["agent_control"]["callbacks"],
        "scope"
    );
    // No native proof is manufactured by this fixture. The real typed Close
    // issuer reached its exact Cell-empty/vacancy/Drained checks. On Linux it
    // may then remove the empty Cell, so do not reopen a missing Cell and call
    // that a second emptiness proof, or claim Detached/full Engine cleanup.
}

fn run(
    label: &str,
    mode: &str,
    unknown: bool,
    check: impl for<'a> FnOnce(&'a mut Lab, &'a PlainOwner) -> Check<'a>,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut lab = fixture(label, mode);
    let metadata = lab
        .api
        .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, &lab.nonce)
        .unwrap();
    if unknown {
        journal::lose_next_commit_observation();
    }
    let prepared = PlainOwner::prepare_for_engine(&mut lab.api, &lab.caller, &metadata);
    let owner = held_owner(&lab);
    if unknown {
        assert!(matches!(prepared, Err(Error::Storage)));
    } else {
        assert!(Arc::ptr_eq(&prepared.unwrap().0, &owner.0));
    }
    runtime.block_on(async {
        let outcome = AssertUnwindSafe(check(&mut lab, &owner))
            .catch_unwind()
            .await;
        // Any check-local IO leases/futures have been dropped before finally.
        // This is actual original-owner retirement, never waitErr as proof.
        let cleanup = owner.retire(&mut lab.api).await;
        eprintln!("LINUX_PLAIN_OWNER_FINALLY_RETIRE_OK={}", cleanup.is_ok());
        if let Err(panic) = outcome {
            resume_unwind(panic);
        }
        cleanup.unwrap();
        assert_closed(&lab, &owner, !unknown, !unknown);
    });
}

async fn start(lab: &Lab, owner: &PlainOwner) -> Arc<PlainAccepted> {
    assert_eq!(event_count(lab, "AgentLaunchStarted"), 1);
    assert!(!lab.root.join("ready").exists() && !lab.root.join("completed").exists());
    let accepted = owner
        .start_with_io(&lab.api, &lab.caller, PlainIo::prepare().await.unwrap())
        .unwrap();
    assert_eq!(accepted.ready().protocol, plain_protocol::LINUX_PROTOCOL);
    assert_eq!(accepted.ready().nonce, lab.nonce);
    assert!(accepted.checked.helper_alive().unwrap());
    assert!(!accepted.checked.tree_empty().unwrap());
    let resources = owner.0.resources.lock().unwrap();
    assert!(resources.known_started && resources.spawn_attempted);
    assert!(resources.launcher.is_some() && resources.child.is_some());
    assert!(!resources.sent);
    drop(resources);
    accepted
}

fn authorize_send(lab: &mut Lab, owner: &PlainOwner) {
    owner.record_owned(&mut lab.api).unwrap();
    let permit = owner.authorize(&mut lab.api, &lab.caller).unwrap().unwrap();
    assert_eq!(event_count(lab, "AgentLaunchAuthorized"), 1);
    owner.send(&lab.api, &lab.caller, permit).unwrap();
    assert!(
        owner
            .authorize(&mut lab.api, &lab.caller)
            .unwrap()
            .is_none()
    );
    assert_eq!(event_count(lab, "AgentLaunchAuthorized"), 1);
}

#[test]
#[ignore = "requires reviewed Linux delegated cgroup and real launcher/stdio fixture"]
fn independent_linux_plain_real_image_ready_once_send_and_natural_lifetime() {
    run("natural", "echo", false, |lab, owner| {
        Box::pin(async move {
            let accepted = start(lab, owner).await;
            authorize_send(lab, owner);
            let (mut writer, mut reader) = owner.take_transport(&lab.api, &lab.caller).unwrap();
            writer.write_all(EXPECTED_INPUT).await.unwrap();
            writer.flush().await.unwrap();
            let mut answer = [0u8; 12];
            tokio::time::timeout(Duration::from_secs(30), reader.read_exact(&mut answer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&answer, EXPECTED_OUTPUT);
            let mut tail = [0u8; 1];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(30), reader.read(&mut tail))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert_eq!(std::fs::read(lab.root.join("completed")).unwrap(), b"echo");
            assert!(!record(lab).closed);
            assert!(accepted.checked.helper_alive().unwrap());
            assert!(!accepted.checked.tree_empty().unwrap());
            // Approved narrow fixture operation, only after actual send+echo EOF:
            // release the parent's own shared credential so Busy cannot be caused
            // by that Guard. No Control/Accepted/Scope/Cell/event/Authority changes.
            let parent_guard = owner.0.resources.lock().unwrap().credential.take().unwrap();
            drop(parent_guard);
            eprintln!("LINUX_PLAIN_PARENT_CREDENTIAL_RELEASED_AFTER_ECHO_EOF=true");
            vacancy_is_busy(owner);
            assert!(accepted.checked.helper_alive().unwrap());
            assert!(!accepted.checked.tree_empty().unwrap());
            assert_eq!(event_count(lab, "AgentLaunchClosed"), 0);
            drop(writer);
            drop(reader);
            owner.retire(&mut lab.api).await.unwrap();
            assert!(!accepted.checked.helper_alive().unwrap());
            assert_closed(lab, owner, true, true);
        })
    });
}

#[test]
#[ignore = "requires reviewed Linux delegated cgroup and real launcher/stdio fixture"]
fn independent_linux_plain_real_transport_lease_cancel_revoke_and_retirement() {
    run("cancel-lease", "park", false, |lab, owner| {
        Box::pin(async move {
            let accepted = start(lab, owner).await;
            authorize_send(lab, owner);
            let (writer, mut reader) = owner.take_transport(&lab.api, &lab.caller).unwrap();
            tokio::time::timeout(Duration::from_secs(30), async {
                while !std::fs::read(lab.root.join("ready")).is_ok_and(|bytes| bytes == b"park") {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(std::fs::read(lab.root.join("ready")).unwrap(), b"park");
            let mut byte = [0u8; 1];
            assert!(reader.read(&mut byte).now_or_never().is_none());
            let control = BusinessControl {
                authority: lab.authority.clone(),
                path: lab.api.store.database_path().to_owned(),
                engine: Arc::default(),
            };
            let cancel = Request::try_from(Command::Cancel {
                v: 1,
                operation_id: lab.operation.clone(),
                controller_epoch: 1,
            })
            .unwrap();
            assert_eq!(
                control.cancel(&lab.caller, &cancel).unwrap().status,
                crate::state::FlowStatus::Cancelled
            );
            lab.api.revoke_principal(&lab.caller.principal).unwrap();
            assert!(matches!(
                owner.take_transport(&lab.api, &lab.caller),
                Err(Error::PermissionDenied)
            ));
            assert_eq!(event_count(lab, "AgentLaunchAuthorized"), 1);
            // No second send permit can be obtained; we never construct/clone one.
            assert!(
                owner
                    .authorize(&mut lab.api, &lab.caller)
                    .unwrap()
                    .is_none()
            );
            let wait = owner.retire(&mut lab.api);
            assert!(Box::pin(wait).now_or_never().is_none());
            // Cancelling the real wait must retain the same owner and Scope.
            assert!(!record(lab).closed);
            assert!(Arc::ptr_eq(&held_owner(lab).0, &owner.0));
            assert!(owner.0.resources.lock().unwrap().retiring);
            assert_eq!(event_count(lab, "IntegrationDriverQuiescing"), 1);
            assert!(matches!(owner.scope().enter(), Err(Error::AgentCancelled)));
            assert_eq!(event_count(lab, "AgentLaunchClosed"), 0);
            drop(writer);
            drop(reader);
            owner.retire(&mut lab.api).await.unwrap();
            assert!(!accepted.checked.helper_alive().unwrap());
            assert!(!lab.root.join("completed").exists());
            assert_closed(lab, owner, true, true);
        })
    });
}

#[test]
#[ignore = "requires reviewed Linux delegated cgroup and real launcher fixture"]
fn independent_linux_plain_unknown_started_retained_no_readback_spawn() {
    run("unknown-started", "echo", true, |lab, owner| {
        Box::pin(async move {
            let committed = record(lab);
            assert!(!committed.closed && !committed.authorized && committed.ready.is_none());
            assert_eq!(event_count(lab, "AgentLaunchStarted"), 1);
            let same = held_owner(lab);
            assert!(Arc::ptr_eq(&same.0, &owner.0));
            {
                let resources = owner.0.resources.lock().unwrap();
                assert!(!resources.preparing && !resources.known_started);
                assert!(!resources.spawn_attempted && resources.child.is_none());
                assert!(resources.launcher.is_none() && resources.credential.is_some());
                assert!(resources.control.plain_tree_empty().unwrap());
            }
            // A fresh authenticated history read above cannot recover a receipt.
            assert!(matches!(
                owner.start_with_io(&lab.api, &lab.caller, PlainIo::prepare().await.unwrap()),
                Err(Error::Transition)
            ));
            assert!(owner.record_owned(&mut lab.api).is_err());
            assert!(owner.authorize(&mut lab.api, &lab.caller).is_err());
            assert!(owner.0.accepted.lock().unwrap().is_none());
            assert!(!lab.root.join("ready").exists() && !lab.root.join("completed").exists());
            vacancy_is_busy(owner);
            owner.retire(&mut lab.api).await.unwrap();
            assert_closed(lab, owner, false, false);
        })
    });
}
