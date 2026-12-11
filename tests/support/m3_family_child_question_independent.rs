//! Independent real retained physical-child question fixtures.
//! Private production LiveController carrier, genuine guarded family and ACP peer.
//! Child of integration::family_setup; external fixture selection required.
#![cfg(all(test, windows, feature = "integration"))]
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    code::integration_worker::FAMILY_MODE,
    definition::LoadedDefinition,
    integration::{facade::Integration, question::QuestionPolicy, request::Request},
    vault::{UnlockedVault, Vault},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const SECRET: &str = "ACPFLOW_FAMILY_EXECUTION_TEST";
const PASSWORD: &[u8] = b"public-synthetic-family-setup-only-password";
struct Fixture {
    mode: String,
    root: PathBuf,
    database: PathBuf,
    launcher: Asset,
    worker_asset: Asset,
    vault: Arc<UnlockedVault>,
    credentials: std::sync::Mutex<Option<(String, crate::integration::facade::Credential)>>,
}
fn selected(name: &str) -> PathBuf {
    let value =
        PathBuf::from(std::env::var_os(name).expect("reviewed real fixture bytes required"));
    assert!(value.is_absolute() && value.is_file());
    dunce::canonicalize(value).unwrap()
}
fn asset(path: &Path) -> Asset {
    let bytes = std::fs::read(path).unwrap();
    Asset {
        path: path.to_str().unwrap().to_owned(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    }
}
impl Fixture {
    fn new(mode: &str) -> Self {
        assert!(matches!(mode, "single" | "both" | "wrong_source"));
        let directory = tempfile::Builder::new()
            .prefix("acpflow-family-setup-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(directory.path()).unwrap();
        let _retained = directory.keep();
        eprintln!("FAMILY_EXECUTION_TASK_ROOT={}", root.display());
        let private = root.join("private");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let database = root.join("state.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap();
        let key = Vault::new(&database, &private.join("key.json")).unwrap();
        key.initialize(PASSWORD).unwrap();
        key.register(SECRET, "public-synthetic-family-execution-value", PASSWORD)
            .unwrap();
        let vault = Arc::new(key.unlock(PASSWORD).unwrap());
        let launcher_path = root.join("launcher.exe");
        let worker_path = root.join("worker.exe");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher_path).unwrap();
        std::fs::copy(selected("M3_PLAIN_CODE_WORKER"), &worker_path).unwrap();
        assert!(
            asset(&worker_path).sha256
                == "0c39a8087d4957ec049023495460773d6cdd0c651a4c270e20ac2dd0b77f67c3"
        );
        std::fs::copy(selected("M3_CHILD_QUESTION_PEER"), root.join("peer.py")).unwrap();
        std::fs::create_dir(root.join("traces")).unwrap();
        std::fs::write(root.join("response.schema.json"),serde_json::to_vec(&json!({"type":"object","properties":{"role":{"type":"string"},"secret_present":{"type":"boolean"},"public_item":{"type":"string"},"choice":{"type":"string"}},"required":["role","secret_present"],"additionalProperties":false})).unwrap()).unwrap();
        Self {
            mode: mode.into(),
            root,
            database,
            launcher: asset(&launcher_path),
            worker_asset: asset(&worker_path),
            vault,
            credentials: std::sync::Mutex::new(None),
        }
    }
    fn api(&self) -> Integration {
        Integration::open(&self.database).unwrap()
    }
    fn plain(&self, role: &str) -> PlainAgentSelection {
        PlainAgentSelection::new(BTreeMap::from([(
            role.to_owned(),
            Deployment::WindowsJob {
                launcher: self.launcher.clone(),
            },
        )]))
        .unwrap()
    }
    fn secrets(&self) -> SecretAgentHost {
        SecretAgentHost::windows(self.vault.clone(), Path::new(&self.launcher.path)).unwrap()
    }
    fn worker(&self, mode: &str) -> IntegrationWorker {
        IntegrationWorker {
            version: 1,
            mode: mode.to_owned(),
            executor: crate::code::EXECUTOR_VERSION.to_owned(),
            asset: self.worker_asset.clone(),
        }
    }
    fn family(&self) -> Integration {
        self.api()
            .with_same_process_family_host(
                self.plain("plain"),
                self.secrets(),
                self.worker(FAMILY_MODE),
            )
            .unwrap()
    }

    fn loaded(&self, label: &str, document: Value) -> LoadedDefinition {
        let source = self.root.join(format!("{label}.json"));
        std::fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
        LoadedDefinition::load(&source).unwrap()
    }
    fn document(&self) -> Value {
        json!({"acpflow_version":"1","flow":{"id":"family_execution","contract_version":"1","outputs":[{"name":"ok","from":"nodes.compute.output.structured.ok"}]},
            "runtimes":{"plain_runtime":{"command":selected("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",self.root.join("peer.py"),"plain",self.root.join("traces"),self.mode]},
                "secret_runtime":{"command":selected("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",self.root.join("peer.py"),"secret",self.root.join("traces"),self.mode],"secret_env_allowlist":[SECRET]}},
            "nodes":[{"id":"plain","type":"agent","runtime":"plain_runtime","permission":"require_approval",
                "input":{"template":"{{index}}:{{item}}"},"workdir_policy":{"deny":["^private/"]},
                "output_contract":{"structured":"json_final","schema_ref":"response.schema.json"},
                "fan_out":{"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"}},
                {"id":"secret","type":"agent","runtime":"secret_runtime","permission":"require_approval",
                "secrets":[SECRET],"input":{"template":"synthetic public input"},"output_contract":{"structured":"json_final","schema_ref":"response.schema.json"}},
                {"id":"compute","type":"code","input":{"source":"nodes.secret.output"},"code":"if(input.node_id !== 'secret' || input.envelope_version !== '1' || input.stop_reason !== 'end_turn' || !input.usage || input.structured.role !== 'secret' || input.structured.secret_present !== true) throw new Error('full S envelope missing'); return {ok:true};",
                "limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}}],
            "edges":[{"id":"begin","from":"start","to":"plain"},
                {"id":"ps","from":"plain","to":"secret"},{"id":"sc","from":"secret","to":"compute"},
                {"id":"end","from":"compute","to":"end"}]})
    }
    fn questions(&self) -> QuestionPolicy {
        QuestionPolicy::parse(&serde_json::to_vec(&json!({"v":1,"nodes":{"plain":{"pick":{"non_secret":true,"schema":question_schema()}}}})).unwrap()).unwrap()
    }
    fn register(
        &self,
        api: &mut Integration,
        id: &str,
        definition: &LoadedDefinition,
    ) -> crate::Result<String> {
        api.register_interactive_workflow(id, definition, &self.root, &self.questions())
    }
}

fn question_schema() -> Value {
    json!({"type":"object","properties":{"choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]})
}

use crate::{
    engine::Engine,
    integration::{facade::Caller, marked_owner::Owner},
    state::FlowStatus,
};
use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt, time::Duration};
use tokio::sync::{mpsc, oneshot};
const VALUE: &str = "public-synthetic-family-execution-value";
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(80), f)
        .await
        .expect("actual retained question deadline")
}
fn request(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
enum Step {
    Continue(Request, oneshot::Sender<crate::Result<FlowStatus>>),
    Finish,
}
struct Active {
    owner: Arc<Owner>,
    caller: Arc<Caller>,
    op: String,
    root: String,
    steps: mpsc::Sender<Step>,
}
impl Active {
    fn continue_request(&self) -> Request {
        request(
            json!({"v":1,"action":"continue","operationId":self.op,"controllerEpoch":self.owner.control().authority.epoch}),
        )
    }
    fn answer_request(&self, id: &str, generation: u32) -> Request {
        request(
            json!({"v":1,"action":"answer_question","operationId":self.op,"controllerEpoch":self.owner.control().authority.epoch,"requestId":id,"generation":generation,"outcome":"accept","data":{"choice":"alpha"}}),
        )
    }
    async fn continue_once(&self) -> crate::Result<FlowStatus> {
        let (send, receive) = oneshot::channel();
        self.steps
            .send(Step::Continue(self.continue_request(), send))
            .await
            .unwrap();
        bounded(receive).await.unwrap()
    }
    async fn finish(&self) {
        self.steps.send(Step::Finish).await.unwrap();
        let result = bounded(self.owner.wait()).await;
        assert!(self.owner.released(), "joined/error is not proof of D");
        assert!(result.is_ok());
    }
    async fn cancel(&self) {
        let control = self.owner.control();
        let r = request(
            json!({"v":1,"action":"cancel","operationId":self.op,"controllerEpoch":control.authority.epoch}),
        );
        assert_eq!(
            control.cancel(&self.caller, &r).unwrap().status,
            FlowStatus::Cancelled
        );
        self.owner.request_stop();
        let _business = bounded(self.owner.wait()).await;
        assert!(self.owner.released());
    }
}
impl Fixture {
    fn store(&self) -> Store {
        Store::open_read_only(&self.database).unwrap()
    }
    fn records(&self) -> Vec<Value> {
        std::fs::read_dir(self.root.join("traces"))
            .unwrap()
            .map(|x| x.unwrap().path())
            .filter(|p| p.extension().is_some_and(|s| s == "json"))
            .flat_map(|p| serde_json::from_slice::<Vec<Value>>(&std::fs::read(p).unwrap()).unwrap())
            .collect()
    }
    fn count(&self, kind: &str) -> usize {
        self.store()
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    fn event_digest(&self) -> String {
        crate::event::digest(
            crate::event::encode(&self.store().events(None).unwrap())
                .unwrap()
                .as_bytes(),
        )
    }
    async fn paused(&self, key: &str) -> Active {
        let mut api = self.family();
        let loaded = self.loaded("question", self.document());
        let revision = self.register(&mut api, "child-question", &loaded).unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "child-question", &revision)
            .unwrap();
        let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
        *self.credentials.lock().unwrap() = Some((principal, credential));
        let conversation = api.new_conversation(&caller).unwrap();
        let receipt=api.start_in_conversation(&caller,&conversation,&request(json!({"v":1,"action":"start","workflow":"child-question","revision":revision,"input":{"items":["red","blue"]},"idempotencyKey":key}))).unwrap();
        let owner = Owner::register(receipt.controller.unwrap(), caller.clone()).unwrap();
        let op = receipt.view.operation_id;
        let root = receipt.view.flow_id;
        let (steps, mut receive) = mpsc::channel(4);
        let (paused, initial) = oneshot::channel();
        let actual_caller = caller.clone();
        let actual_control = owner.control();
        owner
            .start_producer(
                Arc::new(|_| Ok(())),
                None,
                move |mut live, _path| async move {
                    {
                        let actual = live.retained_engine();
                        let bound = actual_control
                            .engine
                            .lock()
                            .unwrap()
                            .engine
                            .clone()
                            .unwrap();
                        assert!(std::sync::Weak::ptr_eq(&Arc::downgrade(&actual), &bound));
                    }
                    let mut last = live.drive_initial().await?;
                    let _ = paused.send(last.status);
                    while let Some(step) = receive.recv().await {
                        match step {
                            Step::Continue(request, reply) => {
                                let result =
                                    live.continue_operation(&actual_caller, &request).await;
                                match result {
                                    Ok(outcome) => {
                                        let status = outcome.status;
                                        last = outcome;
                                        let _ = reply.send(Ok(status));
                                    }
                                    Err(error) => {
                                        let _ = reply.send(Err(error));
                                    }
                                }
                            }
                            Step::Finish => {
                                if last.status == FlowStatus::Succeeded {
                                    return crate::integration::mcp::success(
                                        live.operation_id(),
                                        live.flow_id(),
                                        last.output.ok_or(Error::Corrupt)?.structured,
                                    );
                                }
                                if last.status.terminal() {
                                    return crate::integration::mcp::failure(
                                        live.operation_id(),
                                        "operation_failed",
                                    );
                                }
                                return Err(Error::Busy);
                            }
                        }
                    }
                    Err(Error::Busy)
                },
            )
            .await
            .unwrap();
        assert_eq!(bounded(initial).await.unwrap(), FlowStatus::WaitingHuman);
        assert!(!owner.released());
        Active {
            owner,
            caller,
            op,
            root,
            steps,
        }
    }
    fn closed(&self, a: &Active, terminal: bool) {
        assert!(a.owner.released());
        let s = self.store();
        s.verify_chain().unwrap();
        crate::recovery::scan(&s).unwrap();
        let ids = crate::integration::family_snapshot::validate(&s, &a.root).unwrap();
        assert_eq!(ids.len(), 3);
        let root_events = s.events(Some(&a.root)).unwrap();
        let q: Vec<_> = root_events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .collect();
        let d: Vec<_> = root_events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .collect();
        assert_eq!(q.len(), 1);
        assert_eq!(d.len(), 1);
        assert!(q[0].seq < d[0].seq);
        assert!(!crate::integration::marked_owner::unreleased(s.database_path(), &a.op).unwrap());
        for id in &ids {
            for launch in s.agent_launches(id).unwrap() {
                assert!(launch.closed);
                let closed = s
                    .events(Some(id))
                    .unwrap()
                    .into_iter()
                    .find(|e| e.event_id == format!("agent:{}:AgentLaunchClosed", launch.nonce))
                    .unwrap();
                assert!(closed.seq < d[0].seq);
            }
            drop(Store::maintenance_lock(s.database_path(), id).unwrap());
        }
        drop(Store::maintenance_lock(s.database_path(), &a.op).unwrap());
        drop(
            OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&self.worker_asset.path)
                .unwrap(),
        );
        assert!(
            !crate::event::encode(&s.events(None).unwrap())
                .unwrap()
                .contains(VALUE)
        );
        for id in &ids {
            for node in s.nodes(id).unwrap() {
                if let Some(envelope) = node.output_envelope {
                    assert!(!crate::event::encode(&envelope).unwrap().contains(VALUE));
                }
            }
        }
        let before = self.event_digest();
        let mut fresh = self.api();
        let saved = self.credentials.lock().unwrap();
        let (principal, credential) = saved.as_ref().unwrap();
        let caller = fresh.authenticate(principal, credential).unwrap();
        let result = crate::integration::mcp::terminal_result(&fresh, &caller, &a.op).unwrap();
        assert_eq!(result.is_some(), terminal);
        if s.flow(&a.root).unwrap().status == FlowStatus::Succeeded {
            assert_eq!(
                result.unwrap()["structuredContent"]["outputs"],
                json!({"ok":true})
            );
        }
        assert_eq!(self.event_digest(), before);
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed genuine Windows launcher, worker0c39, Python and independent child-question peer"]
async fn independent_child_question_answer_is_data_explicit_continue_reissues_once() {
    let f = Fixture::new("single");
    let a = f.paused("question-positive").await;
    let questions = f.api().questions(&a.caller, &a.op).unwrap();
    assert_eq!(questions.len(), 1);
    let q = &questions[0];
    assert_eq!(q.status, "pending");
    let child = f.store().node(&q.node_id).unwrap().flow_instance_id;
    assert_ne!(child, a.root);
    assert_eq!(
        f.store().flow(&a.root).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert_eq!(f.count("QuestionRequested"), 1);
    assert_eq!(f.count("prompt_dispatch"), 2);
    assert_eq!(f.count("QuestionConsumed"), 0);
    let before = f
        .records()
        .iter()
        .filter(|r| r["kind"] == "question_sent")
        .count();
    assert_eq!(before, 1);
    let receipt = a
        .owner
        .control()
        .answer_question(&a.caller, &a.answer_request(&q.request_id, q.generation))
        .unwrap();
    assert!(receipt.continuation_required);
    assert_eq!(
        f.api().approval_snapshot(&a.caller, &a.op).unwrap()["continuationRequired"],
        true
    );
    assert_eq!(
        f.store().flow(&a.root).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert_eq!(f.count("prompt_dispatch"), 2);
    assert_eq!(f.count("QuestionResumed"), 0);
    assert_eq!(f.count("QuestionConsumed"), 0);
    assert_eq!(f.count("CodeInitialized"), 0);
    assert_eq!(
        f.records()
            .iter()
            .filter(|r| r["kind"] == "question_sent")
            .count(),
        before
    );
    assert_eq!(f.count("IntegrationContinueAccepted"), 0);
    assert_eq!(a.continue_once().await.unwrap(), FlowStatus::Succeeded);
    assert_eq!(f.count("IntegrationContinueAccepted"), 1);
    let facts = f.store().events(None).unwrap();
    let resumed = facts.iter().find(|e| e.kind == "QuestionResumed").unwrap();
    let accepted = facts
        .iter()
        .find(|e| e.kind == "IntegrationContinueAccepted")
        .unwrap();
    let consumed = facts.iter().find(|e| e.kind == "QuestionConsumed").unwrap();
    assert!(resumed.seq < accepted.seq && accepted.seq < consumed.seq);
    assert_eq!(f.count("QuestionRequested"), 1);
    assert_eq!(f.count("QuestionAnswered"), 1);
    assert_eq!(f.count("QuestionResumed"), 1);
    assert_eq!(f.count("QuestionConsumed"), 1);
    let records = f.records();
    let sent: Vec<_> = records
        .iter()
        .filter(|r| r["kind"] == "question_sent")
        .collect();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0]["rpc"], sent[1]["rpc"]);
    assert_eq!(sent[0]["logical"], sent[1]["logical"]);
    assert_eq!(sent[0]["item"], "0:red");
    assert_eq!(sent[1]["item"], "0:red");
    assert_eq!(
        records
            .iter()
            .filter(|r| r["kind"] == "question_reply"
                && r["pending"] == false
                && r["action"] == "accept")
            .count(),
        1
    );
    let node = f
        .store()
        .nodes(&child)
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "plain")
        .unwrap();
    assert_eq!(node.output_envelope.unwrap().structured["choice"], "alpha");
    let dispatch = f.count("prompt_dispatch");
    let consumed = f.count("QuestionConsumed");
    assert!(matches!(a.continue_once().await, Err(Error::Busy)));
    assert_eq!(f.count("prompt_dispatch"), dispatch);
    assert_eq!(f.count("QuestionConsumed"), consumed);
    assert_eq!(f.count("IntegrationContinueAccepted"), 1);
    assert!(!a.owner.released());
    assert!(
        crate::integration::mcp::terminal_result(&f.api(), &a.caller, &a.op)
            .unwrap()
            .is_none(),
        "root output is not whole-family D"
    );
    a.finish().await;
    f.closed(&a, true);
    let s = f.store();
    let code = s
        .nodes(&a.root)
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "compute")
        .unwrap();
    let l = s.code_ledger(&code.id).unwrap().unwrap();
    l.validate().unwrap();
    assert_eq!(l.limit_ms, 3000);
    assert!(l.episode_count >= 1 && l.spent_ms >= l.episode_count && l.spent_ms <= l.limit_ms);
    assert!(l.sealed && l.episode.is_none() && l.owner.is_none() && l.reserved.is_empty());
    let usage = s.metering_view(&a.root).unwrap();
    assert_eq!(usage.turns.len(), 4);
    assert_eq!(usage.flow_totals.turns, 4);
    assert_eq!(usage.fan_out_groups.len(), 1);
    assert_eq!(usage.fan_out_groups[0].totals.turns, 3);
    assert_eq!(
        usage
            .turns
            .iter()
            .filter(|t| t.flow_instance_id == child)
            .count(),
        2
    );
    // Actual prompt_dispatch defines turns. Interrupted usage may remain unknown;
    // never require a final response the adapter did not actually authenticate.
    assert_eq!(
        usage.flow_totals.input_tokens.known_sum,
        usage
            .turns
            .iter()
            .map(|t| t.known_usage.input_tokens.unwrap_or(0))
            .sum::<u64>()
    );
    assert_eq!(
        usage.flow_totals.output_tokens.known_sum,
        usage
            .turns
            .iter()
            .map(|t| t.known_usage.output_tokens.unwrap_or(0))
            .sum::<u64>()
    );
    assert!((14..=16).contains(&usage.flow_totals.input_tokens.known_sum));
    assert!((21..=24).contains(&usage.flow_totals.output_tokens.known_sum));
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed genuine Windows launcher, worker0c39, Python and independent child-question peer"]
async fn independent_child_question_sibling_source_generation_new_engine_and_revoked_use_refuse() {
    // Two REAL sibling requests, not forged source rows/witnesses. Neither may be
    // selected while another family human slot is present.
    let f = Fixture::new("both");
    let a = f.paused("two-real-sibling-questions").await;
    let requested: Vec<_> = f
        .store()
        .events(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "QuestionRequested")
        .collect();
    assert_eq!(requested.len(), 2);
    assert_ne!(requested[0].node_instance_id, requested[1].node_instance_id);
    let before = f.event_digest();
    for event in &requested {
        let id = event.payload["request_id"].as_str().unwrap();
        let generation = u32::try_from(event.payload["generation"].as_u64().unwrap()).unwrap();
        assert!(matches!(
            a.owner
                .control()
                .answer_question(&a.caller, &a.answer_request(id, generation)),
            Err(Error::Busy)
        ));
    }
    assert_eq!(f.event_digest(), before);
    assert_eq!(f.count("QuestionAnswered"), 0);
    a.cancel().await;
    f.closed(&a, true);
    let event = &requested[0];
    let late = a.answer_request(
        event.payload["request_id"].as_str().unwrap(),
        u32::try_from(event.payload["generation"].as_u64().unwrap()).unwrap(),
    );
    let before = f.event_digest();
    assert!(a.owner.control().answer_question(&a.caller, &late).is_err());
    assert_eq!(f.event_digest(), before);
    // A separate actual source fixture changes its fresh re-presentation, never
    // SQL/catalog/source records. The real original answer must not be handed out.
    let f = Fixture::new("wrong_source");
    let a = f.paused("source-and-engine-refusals").await;
    let questions = f.api().questions(&a.caller, &a.op).unwrap();
    assert_eq!(questions.len(), 1);
    let q = &questions[0];
    let before = f.event_digest();
    assert!(
        a.owner
            .control()
            .answer_question(
                &a.caller,
                &a.answer_request(&q.request_id, q.generation.checked_add(1).unwrap())
            )
            .is_err()
    );
    assert_eq!(f.event_digest(), before);
    let fresh = Engine::new(f.store(), Arc::new(|_| Ok(())));
    assert!(fresh.drive(&a.root).await.is_err());
    let physical = f.store().node(&q.node_id).unwrap().flow_instance_id;
    assert!(fresh.drive(&physical).await.is_err());
    assert_eq!(f.event_digest(), before);
    drop(fresh);
    a.owner
        .control()
        .answer_question(&a.caller, &a.answer_request(&q.request_id, q.generation))
        .unwrap();
    assert_eq!(f.count("QuestionConsumed"), 0);
    let outcome = a.continue_once().await;
    assert_eq!(f.count("QuestionConsumed"), 0);
    assert_eq!(f.count("QuestionAnswered"), 1);
    let rows = f.records();
    let sent: Vec<_> = rows
        .iter()
        .filter(|r| r["kind"] == "question_sent")
        .collect();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0]["logical"], sent[1]["logical"]);
    assert!(rows.iter().any(|r| r["kind"] == "question_refused"));
    if outcome.as_ref().is_ok_and(|status| status.terminal()) {
        a.finish().await;
    } else {
        a.owner.request_stop();
        let _business = bounded(a.owner.wait()).await;
        assert!(a.owner.released());
    }
    let terminal = f.store().flow(&a.root).unwrap().status.terminal();
    f.closed(&a, terminal);
    // Private witness fields/consumer are not exposed here. No test issuer or
    // stolen Arc token: original identity and burn-before-validation are reviewed
    // as source properties, supplemented by these actual guarded API refusals.
}
