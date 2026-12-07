//! Independent real ACP wire tests; no demo/parser/root-test reuse or provider calls.
#[path = "m3_plain_engine_independent.rs"]
mod engine;
#[path = "m3_plain_family_independent.rs"]
mod family;
use super::*;
use crate::{
    acp::{EventSink, Session, SessionReady},
    agent_process::journal,
    envelope::StopReason,
    integration::{control, inner_question, question::QuestionPolicy},
};
use futures_util::FutureExt;
use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

struct AcpFixture {
    lab: Lab,
    root: PathBuf,
    nonce: String,
    events: Arc<Mutex<Vec<(String, Value)>>>,
}
type Check<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

fn schema() -> Value {
    json!({"type":"object","properties":{"choice":{"type":"string","enum":["yes","no"]}},
        "required":["choice"]})
}
fn fixture(label: &str, mode: &str) -> AcpFixture {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-actual-acp-{label}-"))
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("PLAIN_ACP_TASK_ROOT={}", root.display());
    std::fs::create_dir(root.join("workspace")).unwrap();
    std::fs::write(root.join("workspace/seed.txt"), b"independent seed").unwrap();
    let launcher = root.join("frozen-helper.exe");
    std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
    let bytes = std::fs::read(&launcher).unwrap();
    let asset = Asset {
        path: launcher.to_str().unwrap().into(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    };
    let python = selected("M3_PLAIN_ACP_PYTHON");
    let peer = selected("M3_PLAIN_ACP_PEER");
    let definition_path = root.join("flow.json");
    std::fs::write(&definition_path,serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"independent_actual_acp","contract_version":"1"},
        "runtimes":{"peer":{"command":python,"args":["-I","-B","-u",peer,mode,root],"idle_ttl":"17s"}},
        "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval",
          "workdir_policy":{"deny":["^private/"]},"input":{"template":"public task prompt"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"s","from":"start","to":"worker"},{"id":"e","from":"worker","to":"end"}]
    })).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&definition_path).unwrap();
    let database = root.join("ordinary.db");
    let interactive = mode == "question_pending";
    let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
    if interactive {
        setup.store.enable_integration_questions().unwrap();
    }
    drop(setup);
    let backup = root.join("protected-backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    assert_eq!(
        upgrade::guard2(&database, &backup.join("original.db")).unwrap(),
        2
    );
    let mut api = Integration::open(&database)
        .unwrap()
        .with_plain_agent_selection(
            PlainAgentSelection::new(BTreeMap::from([(
                "worker".into(),
                Deployment::WindowsJob { launcher: asset },
            )]))
            .unwrap(),
        )
        .unwrap();
    let workflow = "independent_actual_acp";
    let revision = if interactive {
        let policy = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{
            "independent_question":{"non_secret":true,"schema":schema()}}}}))
            .unwrap(),
        )
        .unwrap();
        api.register_interactive_workflow(workflow, &definition, &root.join("workspace"), &policy)
            .unwrap()
    } else {
        api.register_permission_workflow(workflow, &definition, &root.join("workspace"))
            .unwrap()
    };
    let bundle = Bundle::read(&api.store.connection, workflow, &revision).unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, workflow, &revision).unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
    let flow = format!("f_{}", uuid::Uuid::new_v4().simple());
    let node = store::node_instance_id(&flow, "worker");
    let authority = Arc::new(guard::Authority {
        installation: caller.installation.clone(),
        principal: caller.principal.clone(),
        session: caller.session.clone(),
        operation: operation.clone(),
        flow: flow.clone(),
        epoch: 1,
        live: AtomicBool::new(true),
        tool_permissions: true,
        questions: interactive,
        callback_gate: Mutex::new(()),
        lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
    });
    let input = json!({"public":true});
    let fingerprint =
        admission::fingerprint(workflow, &bundle, &input, &caller.principal, "actual-acp").unwrap();
    let admission = admission::Admission {
        catalog: &bundle.definition,
        caller: &caller,
        workflow,
        revision: &revision,
        key: "actual-acp",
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
                &admission
            )
            .unwrap()
            .inserted
    );
    api.store.start_node(&node, "public task prompt").unwrap();
    let lab = Lab {
        api,
        caller,
        credential,
        authority,
        definition,
        bundle,
        revision,
        operation,
        root: flow,
        node,
        input,
        _temp: None,
    };
    AcpFixture {
        lab,
        root,
        nonce: uuid::Uuid::new_v4().to_string(),
        events: Arc::default(),
    }
}
fn caller(n: &AcpFixture) -> Caller {
    Caller {
        installation: n.lab.caller.installation.clone(),
        principal: n.lab.caller.principal.clone(),
        session: n.lab.caller.session.clone(),
    }
}
fn owner(n: &mut AcpFixture) -> Arc<PlainOwner> {
    let metadata = n
        .lab
        .api
        .plain_request_metadata(&n.lab.caller, &n.lab.operation, &n.lab.node, &n.nonce)
        .unwrap();
    let mut prepared = PlainPrepared::prepare(n.lab.api.store.database_path(), &metadata).unwrap();
    let receipt = n
        .lab
        .api
        .commit_plain_prepared(&n.lab.caller, &mut prepared)
        .unwrap()
        .unwrap();
    Arc::new(PlainOwner::adopt(&n.lab.api, &n.lab.caller, prepared, receipt).unwrap())
}
fn sink(n: &AcpFixture) -> EventSink {
    let events = n.events.clone();
    Arc::new(move |kind, value| {
        events.lock().unwrap().push((kind.into(), value));
        Ok(())
    })
}
fn record(n: &AcpFixture) -> journal::LaunchRecord {
    n.lab.api.store.verify_chain().unwrap();
    n.lab
        .api
        .store
        .agent_launches(&n.lab.root)
        .unwrap()
        .into_iter()
        .find(|r| r.nonce == n.nonce)
        .unwrap()
}
fn run_case(
    label: &str,
    mode: &str,
    check: impl for<'a> FnOnce(&'a mut AcpFixture, Arc<PlainOwner>) -> Check<'a>,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut n = fixture(label, mode);
    let owner = owner(&mut n);
    runtime.block_on(async {
        let result = AssertUnwindSafe(check(&mut n, owner)).catch_unwind().await;
        if !n.lab.authority.live.load(Ordering::Acquire) {
            control::Control {
                authority: n.lab.authority.clone(),
                path: n.lab.api.store.database_path().to_owned(),
                engine: Arc::default(),
            }
            .quarantine()
            .unwrap();
        }
        let cleanup = n.lab.api.retire_plain_agent_connections().await;
        eprintln!("PLAIN_ACP_FINALLY_CLEANUP_OK={}", cleanup.is_ok());
        if let Err(panic) = result {
            resume_unwind(panic);
        }
        cleanup.unwrap();
        assert!(record(&n).closed);
    });
}
async fn marker(root: &std::path::Path, name: &str) {
    let started = Instant::now();
    while !root.join(name).is_file() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "missing fixed peer marker {name}"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(std::fs::read(root.join(name)).unwrap(), b"observed\n");
}
async fn connect(n: &mut AcpFixture, owner: Arc<PlainOwner>) -> Arc<Session> {
    let who = caller(n);
    let events = sink(n);
    n.lab
        .api
        .connect_plain_agent(
            &who,
            owner,
            events,
            Arc::new(tokio::sync::Semaphore::new(1)),
        )
        .await
        .unwrap()
}
async fn open(n: &AcpFixture, session: &Session) {
    assert_eq!(session.native_nonce.as_deref(), Some(n.nonce.as_str()));
    let database = n.lab.api.store.database_path().to_owned();
    let authority = n.lab.authority.clone();
    let node = n.lab.node.clone();
    let nonce = n.nonce.clone();
    let ready: SessionReady = Arc::new(move |id| {
        let mut store = Store::open_existing_integration(&database)?;
        *store
            .integration_context
            .lock()
            .map_err(|_| crate::Error::Storage)? = Some(authority.clone());
        let generation = store.latest_sequence()? as u64 + 1;
        store.set_session_for_launch(&node, id, generation, Some(&nonce))?;
        Ok(())
    });
    assert_eq!(
        session.open(None, sink(n), ready).await.unwrap(),
        "independent-acp-session"
    );
    let events = n.lab.api.store.events(Some(&n.lab.root)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "SessionReady" && e.payload["agent_launch_nonce"] == n.nonce)
            .count(),
        1
    );
}
fn assert_usage_once(n: &AcpFixture, source: &str) {
    let values = n.events.lock().unwrap();
    let usage = values
        .iter()
        .filter(|(kind, _)| kind == "usage_update")
        .collect::<Vec<_>>();
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].1["source"], source);
    assert_eq!(usage[0].1["usage"]["input_tokens"], 3);
    assert_eq!(usage[0].1["usage"]["output_tokens"], 5);
}

#[test]
fn independent_plain_acp_real_turn_permissions_files_and_disabled_question() {
    for mode in ["turn", "callbacks", "write_fence", "question_off"] {
        run_case(mode, mode, move |n, owner| {
            Box::pin(async move {
                let session = connect(n, owner).await;
                session.set_permission_handler(Arc::new(|_| {
                    Ok(crate::permission::PermissionAction::Allow)
                }));
                open(n, &session).await;
                let turn = if mode == "write_fence" {
                    let root = n.root.clone();
                    let mut pending = Box::pin(session.prompt(
                        "public task prompt",
                        sink(n),
                        CancellationToken::new(),
                        Duration::from_secs(30),
                    ));
                    tokio::select! {
                        _=&mut pending=>panic!("write barrier unexpectedly completed"),
                        _=marker(&root,"permission-observed")=>{}
                    }
                    n.lab.authority.live.store(false, Ordering::Release);
                    std::fs::write(root.join("release-write"), b"release\n").unwrap();
                    let result = pending.await;
                    marker(&root, "write-refused").await;
                    n.lab.authority.live.store(true, Ordering::Release);
                    assert!(!root.join("workspace/written.txt").exists());
                    result.unwrap()
                } else {
                    session
                        .prompt(
                            "public task prompt",
                            sink(n),
                            CancellationToken::new(),
                            Duration::from_secs(30),
                        )
                        .await
                        .unwrap()
                };
                assert_eq!(turn.text, "independent ACP result");
                assert_eq!(turn.stop_reason, StopReason::EndTurn);
                assert_eq!(turn.usage.input_tokens, Some(3));
                assert_eq!(turn.usage.output_tokens, Some(5));
                assert_eq!(turn.usage.cache_read_tokens, Some(7));
                assert_eq!(turn.usage.cache_write_tokens, Some(11));
                assert_usage_once(n, "prompt_response");
                if mode == "callbacks" {
                    marker(&n.root, "callbacks-completed").await;
                    assert_eq!(
                        std::fs::read(n.root.join("workspace/written.txt")).unwrap(),
                        b"independent write"
                    );
                }
                if mode == "question_off" {
                    marker(&n.root, "question-refused").await;
                    assert!(
                        !n.lab
                            .api
                            .store
                            .events(Some(&n.lab.root))
                            .unwrap()
                            .iter()
                            .any(|e| e.kind == "QuestionRequested")
                    );
                }
                assert!(n.lab.authority.live.load(Ordering::Acquire));
                session.close().await;
                n.lab.api.retire_plain_agent_connections().await.unwrap();
                assert!(record(n).closed);
            })
        });
    }
}

#[test]
fn independent_plain_acp_permission_and_question_suspend_cancel() {
    for mode in ["permission_wait", "question_pending"] {
        run_case(mode, mode, move |n, owner| {
            Box::pin(async move {
                let session = connect(n, owner).await;
                open(n, &session).await;
                if mode == "permission_wait" {
                    session.set_permission_handler(Arc::new(|_| {
                        Ok(crate::permission::PermissionAction::Suspend)
                    }));
                } else {
                    let database = n.lab.api.store.database_path().to_owned();
                    let authority = n.lab.authority.clone();
                    let node = n.lab.node.clone();
                    session.set_question_handler(Some(Arc::new(move |form| {
                        let mut store = Store::open_existing_integration(&database)?;
                        *store
                            .integration_context
                            .lock()
                            .map_err(|_| crate::Error::Storage)? = Some(authority.clone());
                        store.request_question(
                            &node,
                            &form.question,
                            &form.logical,
                            &form.message,
                            &form.schema,
                            &[],
                        )?;
                        Ok(inner_question::Action::Pending)
                    })));
                }
                assert!(matches!(
                    session
                        .prompt(
                            "public task prompt",
                            sink(n),
                            CancellationToken::new(),
                            Duration::from_secs(30)
                        )
                        .await,
                    Err(crate::Error::AwaitingHuman)
                ));
                marker(&n.root, "cancel-observed").await;
                if mode == "question_pending" {
                    marker(&n.root, "question-pending").await;
                    let questions = n
                        .lab
                        .api
                        .questions(&n.lab.caller, &n.lab.operation)
                        .unwrap();
                    assert_eq!(questions.len(), 1);
                    assert_eq!(questions[0].status, "pending");
                }
                assert_usage_once(n, "interrupted_prompt");
                assert!(!n.root.join("workspace/written.txt").exists());
                n.lab.api.retire_plain_agent_connections().await.unwrap();
                assert!(record(n).closed);
            })
        });
    }
}

#[test]
fn independent_plain_acp_failed_initialize_abandoned_ready_and_early_owner_cleanup() {
    for mode in ["init_fail", "init_park", "never-connect"] {
        run_case(
            mode,
            if mode == "never-connect" {
                "turn"
            } else {
                mode
            },
            move |n, owner| {
                Box::pin(async move {
                    if mode == "never-connect" {
                        assert!(record(n).ready.is_none());
                    } else {
                        let who = caller(n);
                        let events = sink(n);
                        let root = n.root.clone();
                        let mut pending = Box::pin(n.lab.api.connect_plain_agent(
                            &who,
                            owner,
                            events,
                            Arc::new(tokio::sync::Semaphore::new(1)),
                        ));
                        if mode == "init_fail" {
                            assert!(pending.await.is_err());
                        } else {
                            tokio::select! {
                                _=&mut pending=>panic!("initialization park unexpectedly completed"),
                                _=marker(&root,"initialize-entered")=>{}
                            }
                            drop(pending);
                        }
                    }
                    n.lab.api.retire_plain_agent_connections().await.unwrap();
                    assert!(record(n).closed);
                    assert!(n.lab.authority.live.load(Ordering::Acquire));
                    if mode == "never-connect" {
                        assert!(!n.root.join("initialize-entered").exists());
                    }
                })
            },
        );
    }
}

#[test]
fn independent_plain_acp_prompt_cancel_and_abandoned_prompt_cleanup() {
    for abandon in [false, true] {
        run_case(
            if abandon {
                "drop-prompt"
            } else {
                "cancel-prompt"
            },
            "prompt_park",
            move |n, owner| {
                Box::pin(async move {
                    let session = connect(n, owner).await;
                    open(n, &session).await;
                    let cancel = CancellationToken::new();
                    let root = n.root.clone();
                    let mut prompt = Box::pin(session.prompt(
                        "public task prompt",
                        sink(n),
                        cancel.clone(),
                        Duration::from_secs(30),
                    ));
                    tokio::select! {
                        _=&mut prompt=>panic!("parked prompt unexpectedly completed"),
                        _=marker(&root,"prompt-entered")=>{}
                    }
                    if abandon {
                        drop(prompt);
                    } else {
                        cancel.cancel();
                        assert!(matches!(prompt.await, Err(crate::Error::AgentCancelled)));
                        marker(&root, "cancel-observed").await;
                        assert_usage_once(n, "interrupted_prompt");
                    }
                    n.lab.api.retire_plain_agent_connections().await.unwrap();
                    assert!(record(n).closed);
                })
            },
        );
    }
}
