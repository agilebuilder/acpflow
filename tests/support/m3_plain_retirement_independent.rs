//! Independent normal-retirement tests: real typed dual-node admission, no fake SQL births.
use super::*;
use crate::{
    agent_process::{
        journal,
        plain_custody::{PlainIo, PlainTransportRead, PlainTransportWrite},
    },
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    integration::control,
};
use futures_util::FutureExt;
use std::{future::Future, pin::Pin};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Dual {
    lab: Lab,
    second: String,
    nonce_a: String,
    nonce_b: String,
    streams_a: Option<(PlainTransportWrite, PlainTransportRead)>,
}
type Check<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

fn fixture(label: &str) -> Dual {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-normal-retirement-{label}-"))
        .tempdir()
        .unwrap();
    let base = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("PLAIN_RETIREMENT_TASK_ROOT={}", base.display());
    for name in ["workspace", "a-peer", "b-peer"] {
        std::fs::create_dir(base.join(name)).unwrap();
    }
    let launcher = base.join("frozen-helper.exe");
    std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
    let bytes = std::fs::read(&launcher).unwrap();
    let asset = Asset {
        path: launcher.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    let peer = selected("M3_PLAIN_IO_PEER");
    let path = base.join("flow.json");
    std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"normal_retirement_definition","contract_version":"1"},
        "runtimes":{
            "peer_a":{"command":peer,"args":["park",base.join("a-peer")],"idle_ttl":"17s"},
            "peer_b":{"command":peer,"args":["echo",base.join("b-peer")],"idle_ttl":"17s"}},
        "nodes":[
            {"id":"alpha","type":"agent","runtime":"peer_a","permission":"require_approval",
             "workdir_policy":{"deny":["^private/"]},"input":{"template":"public-a"},"output_contract":{"structured":"none"}},
            {"id":"beta","type":"agent","runtime":"peer_b","permission":"require_approval",
             "workdir_policy":{"deny":["^private/"]},"input":{"template":"public-b"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"sa","from":"start","to":"alpha"},
                 {"id":"ab","from":"alpha","to":"beta"},{"id":"be","from":"beta","to":"end"}]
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
    let mut api = Integration::open(&db)
        .unwrap()
        .with_plain_agent_selection(
            PlainAgentSelection::new(BTreeMap::from([
                (
                    "alpha".into(),
                    Deployment::WindowsJob {
                        launcher: asset.clone(),
                    },
                ),
                ("beta".into(), Deployment::WindowsJob { launcher: asset }),
            ]))
            .unwrap(),
        )
        .unwrap();
    let workflow = "independent_normal_retirement";
    let revision = api
        .register_workflow(workflow, &definition, &base.join("workspace"))
        .unwrap();
    let bundle = Bundle::read(&api.store.connection, workflow, &revision).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, workflow, &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
    let root = format!("f_{}", uuid::Uuid::new_v4().simple());
    let node = store::node_instance_id(&root, "alpha");
    let second = store::node_instance_id(&root, "beta");
    assert_ne!(node, second);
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
        workflow,
        &bundle,
        &input,
        &caller.principal,
        "normal-retirement",
    )
    .unwrap();
    let admission = admission::Admission {
        catalog: &bundle.definition,
        caller: &caller,
        workflow,
        revision: &revision,
        key: "normal-retirement",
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
    api.store.start_node(&node, "public-a").unwrap();
    let lab = Lab {
        api,
        caller,
        credential,
        authority,
        definition,
        bundle,
        revision,
        operation,
        root,
        node,
        input,
        _temp: None,
    };
    Dual {
        lab,
        second,
        nonce_a: uuid::Uuid::new_v4().to_string(),
        nonce_b: uuid::Uuid::new_v4().to_string(),
        streams_a: None,
    }
}

fn adopt(n: &mut Dual, second: bool) -> PlainOwner {
    let (node, nonce) = if second {
        (&n.second, &n.nonce_b)
    } else {
        (&n.lab.node, &n.nonce_a)
    };
    let metadata = n
        .lab
        .api
        .plain_request_metadata(&n.lab.caller, &n.lab.operation, node, nonce)
        .unwrap();
    let mut prepared = PlainPrepared::prepare(n.lab.api.store.database_path(), &metadata).unwrap();
    let receipt = n
        .lab
        .api
        .commit_plain_prepared(&n.lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    PlainOwner::adopt(&n.lab.api, &n.lab.caller, prepared, receipt).unwrap()
}

fn quarantine(n: &Dual) {
    control::Control {
        authority: n.lab.authority.clone(),
        path: n.lab.api.store.database_path().to_owned(),
        engine: Arc::default(),
    }
    .quarantine()
    .unwrap();
}

fn run(
    label: &str,
    check: impl for<'a> FnOnce(&'a mut Dual, &'a PlainOwner, &'a PlainOwner) -> Check<'a>,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut n = fixture(label);
    let a = adopt(&mut n, false);
    let mut b = None;
    runtime.block_on(async {
        let result = AssertUnwindSafe(async {
            start(&n, &a).await;
            send(&mut n, &a);
            n.streams_a = Some(a.take_transport(&n.lab.api, &n.lab.caller).unwrap());
            // A retains genuine native custody after its typed node completes.
            // Advance the one legal sequential edge before admitting B: never
            // manufacture concurrent current nodes or same-node open nonces.
            let output = Envelope::normalize(
                EnvelopeMeta {
                    node_id: "alpha".into(),
                    attempt: 1,
                    events_ref: "eventlog://normal-retirement".into(),
                    started_at: "start".into(),
                    finished_at: "finish".into(),
                },
                "synthetic completed node".into(),
                StopReason::EndTurn,
                Usage::default(),
                None,
            )
            .unwrap();
            n.lab.api.store.complete_node(&n.lab.node, &output).unwrap();
            n.lab
                .api
                .store
                .advance(&n.lab.node, "beta", json!({}))
                .unwrap();
            n.lab.api.store.start_node(&n.second, "public-b").unwrap();
            let next_owner = adopt(&mut n, true);
            let b_ref = b.insert(next_owner);
            check(&mut n, &a, b_ref).await;
        })
        .catch_unwind()
        .await;
        // Global quarantine belongs only to this explicit owning-driver finally.
        drop(n.streams_a.take());
        quarantine(&n);
        let ca = a.retire_origin(&mut n.lab.api).await;
        let cb = match &b {
            Some(b) => b.retire_origin(&mut n.lab.api).await,
            None => Ok(()),
        };
        eprintln!(
            "PLAIN_RETIREMENT_FINALLY_A_OK={} PLAIN_RETIREMENT_FINALLY_B_OK={}",
            ca.is_ok(),
            cb.is_ok()
        );
        if let Err(panic) = result {
            resume_unwind(panic);
        }
        ca.unwrap();
        cb.unwrap();
        assert!(record(&n, &n.nonce_a).closed && record(&n, &n.nonce_b).closed);
    });
}

fn record(n: &Dual, nonce: &str) -> journal::LaunchRecord {
    n.lab.api.store.verify_chain().unwrap();
    n.lab
        .api
        .store
        .agent_launches(&n.lab.root)
        .unwrap()
        .into_iter()
        .find(|r| r.nonce == nonce)
        .unwrap()
}
fn events(n: &Dual) -> Vec<crate::event::Event> {
    n.lab.api.store.events(Some(&n.lab.root)).unwrap()
}
fn still_active(n: &Dual) {
    assert!(n.lab.authority.live.load(Ordering::Acquire));
    assert!(n.lab.authority.lock.lock().unwrap().is_some());
    assert!(!events(n).iter().any(|e| matches!(
        e.kind.as_str(),
        "IntegrationDriverQuiescing" | "IntegrationDriverDetached"
    )));
}
async fn start(
    n: &Dual,
    owner: &PlainOwner,
) -> Arc<crate::agent_process::plain_custody::PlainAccepted> {
    owner
        .start_with_io(&n.lab.api, &n.lab.caller, PlainIo::prepare().await.unwrap())
        .unwrap()
}
fn send(n: &mut Dual, owner: &PlainOwner) {
    owner.record_owned(&mut n.lab.api).unwrap();
    let permit = owner
        .authorize(&mut n.lab.api, &n.lab.caller)
        .unwrap()
        .unwrap();
    owner.send(&n.lab.api, &n.lab.caller, permit).unwrap();
}

#[test]
fn independent_plain_retirement_is_local_to_ended_origin_and_sibling_continues() {
    run("siblings", |n, a, b| {
        Box::pin(async move {
            drop(n.streams_a.take());
            let b_ready = start(n, b).await;
            b.record_owned(&mut n.lab.api).unwrap();
            let before = n.lab.api.inspect(&n.lab.caller, &n.lab.operation).unwrap();
            a.retire_origin(&mut n.lab.api).await.unwrap();
            assert!(record(n, &n.nonce_a).closed && !record(n, &n.nonce_b).closed);
            still_active(n);
            let after = n.lab.api.inspect(&n.lab.caller, &n.lab.operation).unwrap();
            assert_eq!(
                serde_json::to_value(before.controller_phase).unwrap(),
                serde_json::to_value(after.controller_phase).unwrap()
            );
            assert_eq!(before.controller_epoch, after.controller_epoch);
            send(n, b);
            let (mut writer, mut reader) = b.take_transport(&n.lab.api, &n.lab.caller).unwrap();
            writer.write_all(b"independent!").await.unwrap();
            let mut response = [0; 12];
            reader.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"stdio-reply!");
            let mut tail = [0; 1];
            assert_eq!(reader.read(&mut tail).await.unwrap(), 0);
            assert!(native_fact(b_ready.ready()).0);
            drop(reader);
            drop(writer);
            still_active(n);
            quarantine(n);
            assert!(!n.lab.authority.live.load(Ordering::Acquire));
            assert!(!matches!(
                b.authorize(&mut n.lab.api, &n.lab.caller),
                Ok(Some(_))
            ));
            b.retire_origin(&mut n.lab.api).await.unwrap();
            assert!(record(n, &n.nonce_b).closed);
        })
    });
}

#[test]
fn independent_plain_retirement_lost_close_observation_retries_exact_original_fact() {
    run("lost-close", |n, a, b| {
        Box::pin(async move {
            drop(n.streams_a.take());
            start(n, b).await;
            b.record_owned(&mut n.lab.api).unwrap();
            journal::lose_plain_close_observation();
            assert!(matches!(
                a.retire_origin(&mut n.lab.api).await,
                Err(crate::Error::Storage)
            ));
            assert!(record(n, &n.nonce_a).closed);
            still_active(n);
            let committed = serde_json::to_value(events(n)).unwrap();
            a.retire_origin(&mut n.lab.api).await.unwrap();
            assert_eq!(serde_json::to_value(events(n)).unwrap(), committed);
            a.retire_origin(&mut n.lab.api).await.unwrap();
            assert_eq!(serde_json::to_value(events(n)).unwrap(), committed);
            still_active(n);
            assert!(
                b.authorize(&mut n.lab.api, &n.lab.caller)
                    .unwrap()
                    .is_some()
            );
        })
    });
}

#[test]
fn independent_plain_retirement_guard_errors_retain_origin_without_global_quarantine() {
    for kind in ["context-arc", "operation-lock", "false-live", "principal"] {
        run(kind, move |n, a, _b| {
            Box::pin(async move {
                let (writer, mut reader) = n.streams_a.take().unwrap();
                let mut held_context = None;
                let mut held_lock = None;
                match kind {
                    "context-arc" => {
                        let old = n.lab.authority.clone();
                        let different = Arc::new(guard::Authority {
                            installation: old.installation.clone(),
                            principal: old.principal.clone(),
                            session: old.session.clone(),
                            operation: old.operation.clone(),
                            flow: old.flow.clone(),
                            epoch: old.epoch,
                            live: AtomicBool::new(true),
                            tool_permissions: old.tool_permissions,
                            questions: old.questions,
                            callback_gate: Mutex::new(()),
                            lock: Mutex::new(None),
                        });
                        held_context = n
                            .lab
                            .api
                            .store
                            .integration_context
                            .lock()
                            .unwrap()
                            .replace(different);
                    }
                    "operation-lock" => held_lock = n.lab.authority.lock.lock().unwrap().take(),
                    "false-live" => n.lab.authority.live.store(false, Ordering::Release),
                    "principal" => n.lab.api.revoke_principal(&n.lab.caller.principal).unwrap(),
                    _ => unreachable!(),
                }
                let refused = {
                    let mut retirement = Box::pin(a.retire_origin(&mut n.lab.api));
                    let first = std::future::poll_fn(|cx| {
                        std::task::Poll::Ready(retirement.as_mut().poll(cx))
                    })
                    .await;
                    // Even a ready database/guard failure must have stopped IO.
                    // A principal failure reaches drain: release its real leases
                    // before resuming, rather than waiting for the 30s Busy timer.
                    let mut byte = [0; 1];
                    assert!(reader.read(&mut byte).await.is_err());
                    drop(reader);
                    drop(writer);
                    match first {
                        std::task::Poll::Ready(result) => result,
                        std::task::Poll::Pending => retirement.await,
                    }
                };
                if kind == "context-arc" {
                    *n.lab.api.store.integration_context.lock().unwrap() = held_context;
                }
                if kind == "operation-lock" {
                    *n.lab.authority.lock.lock().unwrap() = held_lock;
                }
                if kind == "false-live" {
                    n.lab.authority.live.store(true, Ordering::Release);
                }
                assert!(refused.is_err(), "{kind}");
                if kind == "false-live" {
                    assert!(matches!(refused, Err(crate::Error::Busy)));
                }
                assert!(!record(n, &n.nonce_a).closed);
                still_active(n);
                if kind == "principal" {
                    assert!(a.retire_origin(&mut n.lab.api).await.is_err());
                    assert!(!record(n, &n.nonce_a).closed);
                    still_active(n);
                }
            })
        });
    }
}
