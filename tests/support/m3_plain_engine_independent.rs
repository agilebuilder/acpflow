//! Independent actual Engine/Pool and pre-Started cleanup tests.
//! Uses the author's prior real ACP fixture/closed peer, never root test oracles.
use super::*;
use crate::{
    acp::Pool,
    engine::Engine,
    state::{FlowStatus, NodeStatus},
};
fn engine_fixture(label: &str, mode: &str) -> AcpFixture {
    let directory = tempfile::Builder::new()
        .prefix(&format!("acpflow-plain-engine-{label}-"))
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("PLAIN_ENGINE_TASK_ROOT={}", root.display());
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
          "workdir_policy":{"deny":["^private/"]},"input":{"template":"public task prompt"},"output_contract":{"structured":"none"}},{"id":"transform","type":"code","input":{"source":"nodes.worker.output"},"code":"return {received: input.text, changed: input.text.toUpperCase()};"}],
        "edges":[{"id":"s","from":"start","to":"worker"},{"id":"c","from":"worker","to":"transform"},{"id":"e","from":"transform","to":"end"}]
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

fn engine(n: &AcpFixture, enabled: bool) -> Engine {
    let store = Store::open_existing_integration(n.lab.api.store.database_path()).unwrap();
    *store.integration_context.lock().unwrap() = Some(n.lab.authority.clone());
    let engine =
        Engine::new(store, Arc::new(|_| Ok(()))).with_code_worker(selected("M3_PLAIN_CODE_WORKER"));
    if enabled {
        engine.with_plain_custody_checkpoint()
    } else {
        engine
    }
}
fn engine_record(n: &AcpFixture) -> journal::LaunchRecord {
    n.lab.api.store.verify_chain().unwrap();
    let records = n.lab.api.store.agent_launches(&n.lab.root).unwrap();
    assert_eq!(records.len(), 1);
    records.into_iter().next().unwrap()
}
async fn finish(n: &mut AcpFixture, engine: Option<&Engine>) {
    if let Some(engine) = engine {
        engine.shutdown().await;
    }
    let cleaned = n.lab.api.retire_plain_agent_connections().await;
    eprintln!("PLAIN_ENGINE_FINALLY_CLEANUP_OK={}", cleaned.is_ok());
    cleaned.unwrap();
    assert!(PlainOwner::retained(&n.lab.api).unwrap().is_empty());
    n.lab.api.store.verify_chain().unwrap();
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn independent_plain_engine_agent_to_code_actual_output_usage_and_nonce() {
    runtime().block_on(async {
        let mut n = engine_fixture("vertical", "turn");
        assert_eq!(
            n.lab.api.store.node(&n.lab.node).unwrap().status,
            NodeStatus::Pending
        );
        let driver = engine(&n, true);
        let checked = AssertUnwindSafe(async {
            let result = driver.drive(&n.lab.root).await.unwrap();
            assert_eq!(result.status, FlowStatus::Succeeded);
            let output = result.output.unwrap();
            assert_eq!(output.node_id, "transform");
            assert_eq!(
                output.structured,
                json!({"received":"independent ACP result","changed":"INDEPENDENT ACP RESULT"})
            );
            let agent = n.lab.api.store.node(&n.lab.node).unwrap();
            let envelope = agent.output_envelope.unwrap();
            assert_eq!(envelope.text, "independent ACP result");
            assert_eq!(envelope.usage.input_tokens, Some(3));
            assert_eq!(envelope.usage.output_tokens, Some(5));
            assert_eq!(envelope.usage.cache_read_tokens, Some(7));
            assert_eq!(envelope.usage.cache_write_tokens, Some(11));
            let record = engine_record(&n);
            assert!(record.ready.is_some() && record.authorized && record.closed);
            let events = n.lab.api.store.events(Some(&n.lab.root)).unwrap();
                let spawned = events.iter().filter(|e| e.kind == "process_spawned" && e.node_instance_id.as_deref() == Some(n.lab.node.as_str())).collect::<Vec<_>>();
                let exited = events.iter().filter(|e| e.kind == "process_exit" && e.node_instance_id.as_deref() == Some(n.lab.node.as_str())).collect::<Vec<_>>();
                assert_eq!(spawned.len(), 1);
                assert_eq!(exited.len(), 1);
                assert_eq!(spawned[0].payload["plain_launch"], exited[0].payload["plain_launch"]);
                let native = record.ready.as_ref().unwrap().plain().unwrap();
                let observation = &spawned[0].payload;
                assert_eq!(observation["pid"], native.native.pid);
                assert_eq!(exited[0].payload["pid"], native.native.pid);
                assert_eq!(observation["plain_launch"], json!({"version":1,"nonce":record.nonce,"protocol":native.protocol,"creation":native.native.creation,"purpose":record.purpose}));
            let ready = events
                .iter()
                .filter(|e| e.kind == "SessionReady")
                .collect::<Vec<_>>();
            assert_eq!(ready.len(), 1);
            assert_eq!(ready[0].payload["agent_launch_nonce"], record.nonce);
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == "prompt_dispatch")
                    .count(),
                1
            );
            assert_eq!(
                    events
                        .iter()
                        .filter(|e| e.kind == "usage_update"
                            && e.payload["source"] == "prompt_response")
                        .count(),
                    1
                );
            let totals = crate::metering::aggregate(events.into_iter()).unwrap();
            assert_eq!(totals.turns, 1);
            assert_eq!(totals.input_tokens.known_sum, 3);
            assert_eq!(totals.output_tokens.known_sum, 5);
            assert_eq!(totals.cache_read_tokens.known_sum, 7);
            assert_eq!(totals.cache_write_tokens.known_sum, 11);
            assert!(totals.input_tokens.complete && totals.output_tokens.complete);
            marker(&n.root, "prompt-finished").await;
        })
        .catch_unwind()
        .await;
        finish(&mut n, Some(&driver)).await;
        if let Err(panic) = checked {
            resume_unwind(panic);
        }
    });
}

#[test]
fn independent_plain_engine_unknown_started_and_no_commit_cleanup_only() {
    for unknown in [true, false] {
        runtime().block_on(async {
            let mut n = fixture(
                if unknown {
                    "engine-unknown"
                } else {
                    "engine-no-row"
                },
                "turn",
            );
            let metadata = n
                .lab
                .api
                .plain_request_metadata(&n.lab.caller, &n.lab.operation, &n.lab.node, &n.nonce)
                .unwrap();
            let checked = AssertUnwindSafe(async {
                if unknown {
                    journal::lose_next_commit_observation();
                } else {
                    n.lab.authority.live.store(false, Ordering::Release);
                }
                assert!(
                    PlainOwner::prepare_for_engine(&mut n.lab.api, &n.lab.caller, &metadata)
                        .is_err()
                );
                n.lab.authority.live.store(true, Ordering::Release);
                let owners = PlainOwner::retained(&n.lab.api).unwrap();
                assert_eq!(owners.len(), 1);
                let owner = &owners[0];
                assert!(owner.start(&n.lab.api, &n.lab.caller).is_err());
                assert!(owner.authorize(&mut n.lab.api, &n.lab.caller).is_err());
                assert!(owner.pid().is_err());
                assert!(n.lab.api.store.connection.is_autocommit());
                assert!(
                    crate::agent_process::credential::vacant(
                        n.lab.api.store.database_path(),
                        &n.nonce
                    )
                    .is_err()
                );
                let before = n.lab.api.store.events(Some(&n.lab.root)).unwrap();
                assert_eq!(
                    before
                        .iter()
                        .filter(|e| e.kind == "AgentLaunchStarted")
                        .count(),
                    usize::from(unknown)
                );
                assert!(!n.root.join("initialize-entered").exists());
                assert!(!before.iter().any(|e| matches!(
                    e.kind.as_str(),
                    "AgentLaunchOwned" | "AgentLaunchAuthorized" | "SessionReady"
                )));
                n.lab.api.retire_plain_agent_connections().await.unwrap();
                assert!(PlainOwner::retained(&n.lab.api).unwrap().is_empty());
                drop(
                    crate::agent_process::credential::vacant(
                        n.lab.api.store.database_path(),
                        &n.nonce,
                    )
                    .unwrap(),
                );
                let after = n.lab.api.store.events(Some(&n.lab.root)).unwrap();
                if unknown {
                    assert!(record(&n).closed);
                } else {
                    assert!(
                        n.lab
                            .api
                            .store
                            .agent_launches(&n.lab.root)
                            .unwrap()
                            .is_empty()
                    );
                    assert_eq!(
                        before.len(),
                        after.len(),
                        "no fictitious Start/Close for uncommitted liability"
                    );
                }
                assert!(!n.root.join("initialize-entered").exists());
            })
            .catch_unwind()
            .await;
            n.lab.authority.live.store(true, Ordering::Release);
            finish(&mut n, None).await;
            if let Err(panic) = checked {
                resume_unwind(panic);
            }
        });
    }
}

#[test]
fn independent_plain_engine_pool_cache_fresh_authority_and_mismatch_refusal() {
    runtime().block_on(async {
        let mut n = fixture("engine-pool", "turn");
        let pool = Pool::new(2);
        let key = ("peer", n.lab.node.clone());
        let who = caller(&n);
        let node = n.lab.node.clone();
        let checked = AssertUnwindSafe(async {
            let events = sink(&n);
            let first = pool
                .get_or_spawn_plain((key.0, &key.1), &mut n.lab.api, &who, &node, events.clone())
                .await
                .unwrap();
            let second = pool
                .get_or_spawn_plain((key.0, &key.1), &mut n.lab.api, &who, &node, events.clone())
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&first, &second));
            let mut foreign = caller(&n);
            foreign.session = uuid::Uuid::new_v4().to_string();
            assert!(
                pool.get_or_spawn_plain(
                    (key.0, &key.1),
                    &mut n.lab.api,
                    &foreign,
                    &node,
                    events.clone()
                )
                .await
                .is_err()
            );
            let other_node = format!("{}:other", n.lab.root);
            assert!(
                pool.get_or_spawn_plain(
                    (key.0, &key.1),
                    &mut n.lab.api,
                    &who,
                    &other_node,
                    events.clone()
                )
                .await
                .is_err()
            );
            n.lab.authority.live.store(false, Ordering::Release);
            let refused = pool
                .get_or_spawn_plain((key.0, &key.1), &mut n.lab.api, &who, &node, events.clone())
                .await;
            n.lab.authority.live.store(true, Ordering::Release);
            assert!(refused.is_err());
            // Keep the exact OS lock alive outside the authority slot; this is
            // neither a fabricated lock nor transfer to another controller.
            let held_lock = {
                let _gate = n.lab.authority.callback_gate.lock().unwrap();
                n.lab.authority.lock.lock().unwrap().take().unwrap()
            };
            let without_lock = AssertUnwindSafe(pool.get_or_spawn_plain(
                (key.0, &key.1),
                &mut n.lab.api,
                &who,
                &node,
                events.clone(),
            ))
            .catch_unwind()
            .await;
            {
                let _gate = n.lab.authority.callback_gate.lock().unwrap();
                let mut slot = n.lab.authority.lock.lock().unwrap();
                assert!(slot.is_none());
                *slot = Some(held_lock);
            }
            // Restore the original lock before propagating any panic/error.
            let without_lock = match without_lock {
                Ok(result) => result,
                Err(panic) => resume_unwind(panic),
            };
            assert!(without_lock.is_err());
            assert_eq!(
                n.lab.api.store.agent_launches(&n.lab.root).unwrap().len(),
                1
            );
            let flow = n.lab.api.store.flow(&n.lab.root).unwrap();
            let agent = flow
                .definition
                .definition
                .nodes
                .iter()
                .find_map(|value| match value {
                    crate::definition::Node::Agent(a) => Some(a),
                    _ => None,
                })
                .unwrap();
            assert!(
                pool.get_or_spawn(
                    (key.0, &key.1),
                    &flow.definition.runtimes["peer"],
                    &flow.workspace,
                    &agent.workdir_policy.deny,
                    &agent.permission,
                    events
                )
                .await
                .is_err(),
                "plain cache must not be reused through legacy request"
            );
            n.nonce = first.native_nonce.clone().unwrap();
            open(&n, &first).await;
            let turn = first
                .prompt(
                    "public task prompt",
                    sink(&n),
                    CancellationToken::new(),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            assert_eq!(turn.text, "independent ACP result");
            assert_usage_once(&n, "prompt_response");
        })
        .catch_unwind()
        .await;
        pool.shutdown().await;
        finish(&mut n, None).await;
        if let Err(panic) = checked {
            resume_unwind(panic);
        }
    });
}

#[test]
fn independent_plain_engine_public_gate_failure_and_actual_cancel_cleanup() {
    for mode in ["gate", "init_fail", "prompt_park"] {
        runtime().block_on(async {
            let mut n = engine_fixture(mode, if mode == "gate" { "turn" } else { mode });
            let driver = engine(&n, mode != "gate");
            let checked = AssertUnwindSafe(async {
                if mode == "gate" {
                    assert!(driver.drive(&n.lab.root).await.is_err());
                    assert!(
                        n.lab
                            .api
                            .store
                            .agent_launches(&n.lab.root)
                            .unwrap()
                            .is_empty()
                    );
                    assert!(!n.root.join("initialize-entered").exists());
                } else if mode == "init_fail" {
                    let result = driver.drive(&n.lab.root).await;
                    assert!(
                        result.is_err()
                            || result
                                .as_ref()
                                .is_ok_and(|r| r.status == FlowStatus::Failed)
                    );
                    assert!(!n.root.join("prompt-entered").exists());
                } else {
                    let mut drive = driver.drive(&n.lab.root);
                    tokio::select! {
                        _=&mut drive=>panic!("parked Engine unexpectedly completed"),
                        _=marker(&n.root,"prompt-entered")=>{}
                    }
                    driver.cancel(&n.lab.root).unwrap();
                    let result = drive.await.unwrap();
                    assert_eq!(result.status, FlowStatus::Cancelled);
                    marker(&n.root, "cancel-observed").await;
                }
                if mode != "gate" {
                    assert!(engine_record(&n).closed);
                    assert!(PlainOwner::retained(&n.lab.api).unwrap().is_empty());
                }
            })
            .catch_unwind()
            .await;
            finish(&mut n, Some(&driver)).await;
            if let Err(panic) = checked {
                resume_unwind(panic);
            }
        });
    }
}
