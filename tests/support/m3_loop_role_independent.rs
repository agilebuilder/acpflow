//! Independent actual retained loop-role fixtures; external assets required.
//! Intended child of integration::family_setup, no test-hooks or fake issuers.
#![cfg(all(test, windows, feature = "integration"))]
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Integration},
        marked_owner::Owner,
        question::QuestionPolicy,
        request::Request,
    },
    state::FlowStatus,
    vault::{UnlockedVault, Vault},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
const NAME: &str = "ACPFLOW_LOOP_ROLE_TEST";
const FIRST: &str = "public-synthetic-loop-first-revision";
const SECOND: &str = "public-synthetic-loop-second-revision";
const PASSWORD: &[u8] = b"public-synthetic-loop-password";
fn selected(name: &str) -> PathBuf {
    let p = PathBuf::from(std::env::var_os(name).expect("reviewed actual fixture required"));
    assert!(p.is_absolute() && p.is_file());
    dunce::canonicalize(p).unwrap()
}
fn asset(path: &Path) -> Asset {
    let bytes = std::fs::read(path).unwrap();
    Asset {
        path: path.to_str().unwrap().to_owned(),
        sha256: crate::event::digest(&bytes),
        bytes: bytes.len() as u64,
    }
}
fn req(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
fn schema() -> Value {
    json!({"type":"object","properties":{"choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]})
}
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(80), f)
        .await
        .expect("actual loop fixture deadline")
}
struct Fixture {
    root: PathBuf,
    db: PathBuf,
    launcher: Asset,
    vault: Arc<UnlockedVault>,
    first_revision: String,
    mode: String,
    credentials: std::sync::Mutex<Option<(String, crate::integration::facade::Credential)>>,
}
impl Fixture {
    fn new(mode: &str) -> Self {
        assert!(matches!(mode, "reuse" | "wait_reset"));
        let temp = tempfile::Builder::new()
            .prefix("acpflow-loop-role-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _saved = temp.keep();
        eprintln!("LOOP_ROLE_TASK_ROOT={}", root.display());
        let private = root.join("private");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let db = root.join("engine.db");
        let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
        api.store.enable_integration_questions().unwrap();
        drop(api);
        crate::integration::upgrade::guard2(&db, &private.join("original.db")).unwrap();
        let key = Vault::new(&db, &private.join("key.json")).unwrap();
        key.initialize(PASSWORD).unwrap();
        let first_revision = key.register(NAME, FIRST, PASSWORD).unwrap().revision;
        let vault = Arc::new(key.unlock(PASSWORD).unwrap());
        let launcher = root.join("launcher.exe");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
        std::fs::copy(selected("M3_LOOP_ROLE_PEER"), root.join("peer.py")).unwrap();
        std::fs::create_dir(root.join("traces")).unwrap();
        std::fs::write(root.join("response.schema.json"),serde_json::to_vec(&json!({"type":"object","properties":{"role":{"type":"string","enum":["plain","secret"]},"round":{"type":"integer"},"revision_ok":{"type":"boolean"},"choice":{"type":"string"}},"required":["role","round","revision_ok"],"additionalProperties":false})).unwrap()).unwrap();
        Self {
            root,
            db,
            launcher: asset(&launcher),
            vault,
            first_revision,
            mode: mode.into(),
            credentials: std::sync::Mutex::new(None),
        }
    }
    fn api(&self) -> Integration {
        Integration::open(&self.db).unwrap()
    }
    fn store(&self) -> Store {
        Store::open_read_only(&self.db).unwrap()
    }
    fn plain(&self) -> PlainAgentSelection {
        PlainAgentSelection::new(BTreeMap::from([(
            "plain".into(),
            Deployment::WindowsJob {
                launcher: self.launcher.clone(),
            },
        )]))
        .unwrap()
    }
    fn secret(&self) -> SecretAgentHost {
        SecretAgentHost::windows(self.vault.clone(), Path::new(&self.launcher.path)).unwrap()
    }
    fn host(&self) -> Integration {
        self.api()
            .with_same_process_loop_host(self.plain(), self.secret())
            .unwrap()
    }
    fn document(&self) -> Value {
        let python = selected("M3_PLAIN_ACP_PYTHON");
        let peer = self.root.join("peer.py");
        let trace = self.root.join("traces");
        let p = json!({"id":"plain","type":"agent","runtime":"plain_runtime","permission":"require_approval","input":{"template":"loop-input={{flow.input.structured}}"},"workdir_policy":{"deny":["^private/"]},"output_contract":{"structured":"json_final","schema_ref":"response.schema.json"}});
        let s = json!({"id":"secret","type":"agent","runtime":"secret_runtime","permission":"require_approval","secrets":[NAME],"input":{"template":"loop-input={{nodes.plain.output.structured}}"},"output_contract":{"structured":"json_final","schema_ref":"response.schema.json"}});
        let mut nodes = vec![p, s];
        let mut body = vec!["nodes.plain", "nodes.secret"];
        let mut edges = vec![
            json!({"id":"enter","from":"start","to":"plain"}),
            json!({"id":"ps","from":"plain","to":"secret"}),
            json!({"id":"done","from":"secret","to":"end"}),
        ];
        if self.mode == "wait_reset" {
            nodes[0]["on_failure"] = json!({"default_output":{"structured":{"role":"plain","round":1,"revision_ok":true,"choice":"degraded"}}});
            nodes.push(json!({"id":"permit","type":"approval","input":{"template":"Approve a synthetic loop step"},"approve_edge":"approve","reject_edge":"reject"}));
            body = vec!["nodes.plain", "nodes.permit", "nodes.secret"];
            edges = vec![
                json!({"id":"enter","from":"start","to":"plain"}),
                json!({"id":"pa","from":"plain","to":"permit"}),
                json!({"id":"approve","from":"permit","to":"secret"}),
                json!({"id":"reject","from":"permit","to":"secret"}),
                json!({"id":"done","from":"secret","to":"end"}),
            ];
        }
        json!({"acpflow_version":"1","flow":{"id":"loop_roles_independent","contract_version":"1","outputs":[{"name":"round","from":"nodes.secret.output.structured.round"}]},
   "loop_region":{"id":"rounds","max_iterations":2,"body":body,"exit_gate":"nodes.secret.output.structured.round == 2","on_exhausted":"done"},
   "runtimes":{"plain_runtime":{"command":python,"args":["-I","-B","-u",peer,"plain",trace,self.mode]},"secret_runtime":{"command":python,"args":["-I","-B","-u",peer,"secret",trace,self.mode],"secret_env_allowlist":[NAME]}},"nodes":nodes,"edges":edges})
    }
    fn questions(&self) -> QuestionPolicy {
        QuestionPolicy::parse(
            &serde_json::to_vec(
                &json!({"v":1,"nodes":{"plain":{"pick":{"non_secret":true,"schema":schema()}}}}),
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn records(&self) -> Vec<Value> {
        std::fs::read_dir(self.root.join("traces"))
            .unwrap()
            .map(|p| p.unwrap().path())
            .filter(|p| p.extension().is_some_and(|s| s == "json"))
            .flat_map(|p| serde_json::from_slice::<Vec<Value>>(&std::fs::read(p).unwrap()).unwrap())
            .collect()
    }
    fn count(&self, k: &str) -> usize {
        self.store()
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == k)
            .count()
    }
    fn digest(&self) -> String {
        crate::event::digest(
            crate::event::encode(&self.store().events(None).unwrap())
                .unwrap()
                .as_bytes(),
        )
    }
    fn release_exit(&self) {
        std::fs::write(
            self.root.join("traces/release-exit"),
            b"release actual own peer exit",
        )
        .unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::write(self.root.join("traces/release-exit"), b"unblock on exit");
    }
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
    frozen: String,
}
impl Active {
    async fn begin_continue(&self) -> oneshot::Receiver<crate::Result<FlowStatus>> {
        let (send, receive) = oneshot::channel();
        let request = req(
            json!({"v":1,"action":"continue","operationId":self.op,"controllerEpoch":self.owner.control().authority.epoch}),
        );
        self.steps
            .send(Step::Continue(request, send))
            .await
            .unwrap();
        receive
    }
    async fn continue_once(&self) -> crate::Result<FlowStatus> {
        bounded(self.begin_continue().await).await.unwrap()
    }
    async fn finish(&self) {
        self.steps.send(Step::Finish).await.unwrap();
        let result = bounded(self.owner.wait()).await;
        assert!(self.owner.released());
        assert!(result.is_ok());
    }
}
impl Fixture {
    async fn start(&self, key: &str, rotate: bool) -> (Active, FlowStatus) {
        let mut catalog = self
            .api()
            .with_same_process_loop_setup(self.plain(), self.secret())
            .unwrap();
        let path = self.root.join("flow.json");
        std::fs::write(&path, serde_json::to_vec(&self.document()).unwrap()).unwrap();
        let loaded = LoadedDefinition::load(&path).unwrap();
        let revision = catalog
            .register_interactive_workflow("loop", &loaded, &self.root, &self.questions())
            .unwrap();
        let bundle =
            crate::integration::facade::Bundle::read(&catalog.store.connection, "loop", &revision)
                .unwrap();
        assert!(bundle.definition.secret_bindings.is_none());
        drop(catalog);
        let mut api = self.host();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "loop", &revision).unwrap();
        let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
        *self.credentials.lock().unwrap() = Some((principal, credential));
        let conversation = api.new_conversation(&caller).unwrap();
        let receipt=api.start_in_conversation(&caller,&conversation,&req(json!({"v":1,"action":"start","workflow":"loop","revision":revision,"input":{"structured":{"seed":"public"}},"idempotencyKey":key}))).unwrap();
        let owner = Owner::register(receipt.controller.unwrap(), caller.clone()).unwrap();
        let root = receipt.view.flow_id;
        let op = receipt.view.operation_id;
        let flow = self.store().flow(&root).unwrap();
        assert!(
            flow.definition.integration_worker.is_none() && flow.definition.code_executor.is_none()
        );
        let frozen = crate::event::encode(&flow.definition.secret_bindings).unwrap();
        assert!(frozen.contains(&self.first_revision));
        if rotate {
            let key = Vault::new(&self.db, &self.root.join("private/key.json")).unwrap();
            let newer = key.register(NAME, SECOND, PASSWORD).unwrap();
            assert_ne!(newer.revision, self.first_revision);
            assert!(
                crate::event::encode(&self.store().flow(&root).unwrap().definition.secret_bindings)
                    .unwrap()
                    == frozen
            );
        }
        let (steps, mut commands) = mpsc::channel(4);
        let (send, initial) = oneshot::channel();
        let original = owner.control();
        let actual_caller = caller.clone();
        owner
            .start_producer(Arc::new(|_| Ok(())), None, move |mut live, _| async move {
                {
                    let actual = live.retained_engine();
                    let bound = original.engine.lock().unwrap().engine.clone().unwrap();
                    assert!(std::sync::Weak::ptr_eq(&Arc::downgrade(&actual), &bound));
                }
                let mut last = live.drive_initial().await?;
                let _ = send.send(last.status);
                while let Some(step) = commands.recv().await {
                    match step {
                        Step::Continue(request, reply) => {
                            match live.continue_operation(&actual_caller, &request).await {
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
            })
            .await
            .unwrap();
        let status = bounded(initial).await.unwrap();
        (
            Active {
                owner,
                caller,
                op,
                root,
                steps,
                frozen,
            },
            status,
        )
    }
    fn occurrence(&self, a: &Active, role: &str, iteration: u32) -> crate::store::NodeInstance {
        self.store()
            .nodes(&a.root)
            .unwrap()
            .into_iter()
            .find(|n| {
                n.node_id == role
                    && n.region_id.as_deref() == Some("rounds")
                    && n.iteration == Some(iteration)
            })
            .unwrap()
    }
    fn decision(
        &self,
        a: &Active,
        request: &crate::integration::interaction::ApprovalView,
        generation: u32,
        decision: &str,
    ) -> Request {
        req(
            json!({"v":1,"action":"decide","operationId":a.op,"controllerEpoch":a.owner.control().authority.epoch,"requestId":request.request_id,"generation":generation,"decision":decision}),
        )
    }
    fn approval(&self, a: &Active) -> crate::integration::interaction::ApprovalView {
        let mut rows = self.api().interactions(&a.caller, &a.op).unwrap();
        assert_eq!(rows.len(), 1);
        let row = rows.pop().unwrap();
        assert_eq!(row.kind, "approval");
        row
    }
    fn approve_without_drive(&self, a: &Active) -> crate::integration::interaction::ApprovalView {
        let row = self.approval(a);
        let dispatch = self.count("prompt_dispatch");
        let control = a.owner.control();
        let receipt = control
            .decide(
                &a.caller,
                &self.decision(a, &row, row.generation, "approve"),
            )
            .unwrap();
        assert!(receipt.continuation_required);
        assert_eq!(self.count("prompt_dispatch"), dispatch);
        row
    }
    fn closed(&self, a: &Active, revoked: bool) {
        assert!(a.owner.released());
        let s = self.store();
        s.verify_chain().unwrap();
        crate::recovery::scan(&s).unwrap();
        assert_eq!(s.flows().unwrap().len(), 1);
        assert!(s.descendant_flows(&a.root).unwrap().is_empty());
        assert!(!crate::integration::marked_owner::unreleased(s.database_path(), &a.op).unwrap());
        let events = s.events(Some(&a.root)).unwrap();
        let q: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .collect();
        let d: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .collect();
        assert_eq!(q.len(), 1);
        assert_eq!(d.len(), 1);
        assert!(q[0].seq < d[0].seq);
        let launches = s.agent_launches(&a.root).unwrap();
        assert!(launches.len() >= 2);
        for launch in launches {
            assert!(launch.closed && launch.ready.is_some());
            let close = events
                .iter()
                .find(|e| e.event_id == format!("agent:{}:AgentLaunchClosed", launch.nonce))
                .unwrap();
            assert!(close.seq < d[0].seq);
        }
        assert!(!events.iter().any(|e| e.kind.starts_with("Code")));
        for node in s.nodes(&a.root).unwrap() {
            assert!(s.code_ledger(&node.id).unwrap().is_none());
            if let Some(output) = node.output_envelope {
                let raw = crate::event::encode(&output).unwrap();
                assert!(!raw.contains(FIRST) && !raw.contains(SECOND));
            }
        }
        let raw = crate::event::encode(&events).unwrap();
        assert!(!raw.contains(FIRST) && !raw.contains(SECOND));
        assert!(
            crate::event::encode(&s.flow(&a.root).unwrap().definition.secret_bindings).unwrap()
                == a.frozen
        );
        if s.flow(&a.root).unwrap().status.terminal() {
            let n: i64 = s
                .connection
                .query_row(
                    "SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND released=0",
                    [&a.root],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0);
        }
        drop(Store::maintenance_lock(s.database_path(), &a.root).unwrap());
        drop(Store::maintenance_lock(s.database_path(), &a.op).unwrap());
        let before = self.digest();
        let mut api = self.api();
        let saved = self.credentials.lock().unwrap();
        let (principal, credential) = saved.as_ref().unwrap();
        if revoked {
            assert!(api.authenticate(principal, credential).is_err());
            assert!(crate::integration::mcp::terminal_result(&api, &a.caller, &a.op).is_err());
        } else {
            let caller = api.authenticate(principal, credential).unwrap();
            let value = crate::integration::mcp::terminal_result(&api, &caller, &a.op)
                .unwrap()
                .unwrap();
            assert_eq!(value["structuredContent"]["outputs"], json!({"round":2}));
        }
        assert_eq!(self.digest(), before);
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed genuine Windows launcher, Python and independent loop peer"]
async fn independent_loop_two_round_role_reuse_first_revision_and_full_native_d() {
    let f = Fixture::new("reuse");
    let (a, status) = f.start("loop-two-round-reuse", true).await;
    assert_eq!(status, FlowStatus::Succeeded);
    assert!(!a.owner.released());
    assert!(
        crate::integration::mcp::terminal_result(&f.api(), &a.caller, &a.op)
            .unwrap()
            .is_none()
    );
    let s = f.store();
    let p1 = f.occurrence(&a, "plain", 1);
    let p2 = f.occurrence(&a, "plain", 2);
    let s1 = f.occurrence(&a, "secret", 1);
    let s2 = f.occurrence(&a, "secret", 2);
    assert_eq!(
        s.loop_round(&p1).unwrap().unwrap().input,
        json!({"structured":{"seed":"public"}})
    );
    assert_eq!(
        s.loop_round(&p2).unwrap().unwrap().input,
        s1.output_envelope.clone().unwrap().as_value().unwrap()
    );
    assert_eq!(p2.output_envelope.as_ref().unwrap().structured["round"], 2);
    assert_eq!(s2.output_envelope.as_ref().unwrap().structured["round"], 2);
    assert_eq!(f.count("LoopSessionTransfer"), 2);
    assert_eq!(f.count("LoopSessionRebuilt"), 0);
    assert_eq!(f.count("prompt_dispatch"), 4);
    let launches = s.agent_launches(&a.root).unwrap();
    assert_eq!(launches.len(), 2);
    let plain = launches.iter().find(|l| l.purpose.is_some()).unwrap();
    let secret = launches.iter().find(|l| l.purpose.is_none()).unwrap();
    assert_eq!(plain.birth_node_id, p1.id);
    assert_eq!(secret.birth_node_id, s1.id);
    assert_ne!(plain.nonce, secret.nonce);
    let ready = s
        .events(Some(&a.root))
        .unwrap()
        .into_iter()
        .filter(|e| {
            e.kind == "SessionReady" && e.node_instance_id.as_deref() == Some(p2.id.as_str())
        })
        .last()
        .unwrap();
    assert!(ready.payload["agent_launch_nonce"] == plain.nonce);
    let rows = f.records();
    for role in ["plain", "secret"] {
        let sessions: BTreeSet<_> = rows
            .iter()
            .filter(|r| r["role"] == role && r["kind"] == "session_opened")
            .map(|r| r["session"].as_str().unwrap())
            .collect();
        assert_eq!(sessions.len(), 1);
        let rounds: BTreeSet<_> = rows
            .iter()
            .filter(|r| r["role"] == role && r["kind"] == "completed")
            .map(|r| r["round"].as_u64().unwrap())
            .collect();
        assert_eq!(rounds, BTreeSet::from([1, 2]));
    }
    assert_eq!(
        rows.iter()
            .filter(|r| r["role"] == "secret"
                && r["kind"] == "declared_env_checked"
                && r["first_revision"] == true)
            .count(),
        1
    );
    let usage = s.metering_view(&a.root).unwrap();
    assert_eq!(usage.flow_totals.turns, 4);
    assert_eq!(usage.turns.len(), 4);
    assert_eq!(usage.flow_totals.input_tokens.known_sum, 18);
    assert_eq!(usage.flow_totals.output_tokens.known_sum, 28);
    assert!(usage.flow_totals.input_tokens.complete && usage.flow_totals.output_tokens.complete);
    a.finish().await;
    f.closed(&a, false);
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed genuine Windows launcher, Python and independent loop peer"]
async fn independent_loop_retained_question_approval_reset_sibling_and_revoked_cancel() {
    let f = Fixture::new("wait_reset");
    let (a, status) = f.start("loop-wait-reset", false).await;
    assert_eq!(status, FlowStatus::WaitingHuman);
    let questions = f.api().questions(&a.caller, &a.op).unwrap();
    assert_eq!(questions.len(), 1);
    let q = &questions[0];
    let first = f.store().node(&q.node_id).unwrap();
    assert_eq!(first.node_id, "plain");
    assert_eq!(first.iteration, Some(1));
    let answer = req(
        json!({"v":1,"action":"answer_question","operationId":a.op,"controllerEpoch":a.owner.control().authority.epoch,"requestId":q.request_id,"generation":q.generation,"outcome":"accept","data":{"choice":"alpha"}}),
    );
    let dispatch = f.count("prompt_dispatch");
    assert!(
        a.owner
            .control()
            .answer_question(&a.caller, &answer)
            .unwrap()
            .continuation_required
    );
    assert_eq!(f.count("prompt_dispatch"), dispatch);
    assert_eq!(f.count("QuestionConsumed"), 0);
    let continuation = a.begin_continue().await;
    bounded(async {
        loop {
            if f.records().iter().any(|r| r["kind"] == "exit_barrier") {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(f.count("QuestionConsumed"), 1);
    let store = f.store();
    crate::recovery::scan(&store).unwrap();
    let events = store.events(Some(&a.root)).unwrap();
    let ready = events
        .iter()
        .filter(|e| {
            e.kind == "SessionReady" && e.node_instance_id.as_deref() == Some(first.id.as_str())
        })
        .last()
        .unwrap();
    let nonce = ready.payload["agent_launch_nonce"]
        .as_str()
        .expect("actual native session link");
    let launch = store
        .agent_launches(&a.root)
        .unwrap()
        .into_iter()
        .find(|l| l.nonce == nonce)
        .unwrap();
    let purpose = launch.purpose.as_ref().unwrap();
    assert_eq!(purpose.root_flow_id, a.root);
    assert_eq!(purpose.birth_flow_id, a.root);
    assert_eq!(purpose.operation_id, a.op);
    assert_eq!(purpose.physical_node_id, first.id);
    assert_eq!(purpose.controller_epoch, a.owner.control().authority.epoch);
    assert!(!launch.closed && launch.ready.is_some());
    let ready_origin = launch.ready.as_ref().unwrap().plain().unwrap();
    assert!(ready_origin.purpose == *purpose && ready_origin.nonce == launch.nonce);
    // Common registry keyed by the actual authenticated session's launch nonce,
    // not Secret-only retained_scopes; no scope/proof is created by this test.
    let old_scope = crate::acp::callback_scope::Scope::registered(nonce)
        .unwrap()
        .unwrap();
    drop(old_scope.enter().unwrap());
    f.release_exit();
    assert_eq!(
        bounded(continuation).await.unwrap().unwrap(),
        FlowStatus::WaitingHuman
    );
    let approval1 = f.approve_without_drive(&a);
    assert_eq!(f.occurrence(&a, "permit", 1).id, approval1.node_id);
    assert_eq!(a.continue_once().await.unwrap(), FlowStatus::WaitingHuman);
    let p2 = f.occurrence(&a, "plain", 2);
    let s1 = f.occurrence(&a, "secret", 1);
    let approval2 = f.approval(&a);
    assert_eq!(approval2.node_id, f.occurrence(&a, "permit", 2).id);
    assert_eq!(f.count("LoopSessionRebuilt"), 1);
    let store = f.store();
    crate::recovery::scan(&store).unwrap();
    let launches = store.agent_launches(&a.root).unwrap();
    let replacement = launches.iter().find(|l| l.birth_node_id == p2.id).unwrap();
    assert_ne!(replacement.nonce, launch.nonce);
    let secret: Vec<_> = launches
        .iter()
        .filter(|l| l.birth_node_id == s1.id)
        .collect();
    assert_eq!(secret.len(), 1);
    assert!(
        !secret[0].closed,
        "Plain replacement cannot retire its sibling Secret"
    );
    let events = store.events(Some(&a.root)).unwrap();
    let closed = events
        .iter()
        .find(|e| e.event_id == format!("agent:{}:AgentLaunchClosed", launch.nonce))
        .unwrap();
    let started = events
        .iter()
        .find(|e| e.event_id == format!("agent:{}:AgentLaunchStarted", replacement.nonce))
        .unwrap();
    assert!(closed.seq < started.seq);
    assert!(matches!(old_scope.enter(), Err(Error::AgentCancelled)));
    assert_eq!(f.count("QuestionRequested"), 1);
    assert_eq!(f.count("QuestionAnswered"), 1);
    assert_eq!(f.count("QuestionConsumed"), 1);
    let sent: Vec<_> = f
        .records()
        .into_iter()
        .filter(|r| r["kind"] == "question_sent")
        .collect();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0]["rpc"], sent[1]["rpc"]);
    assert_eq!(sent[0]["logical"], sent[1]["logical"]);
    let before = f.digest();
    let control = a.owner.control();
    assert!(
        control
            .decide(
                &a.caller,
                &f.decision(
                    &a,
                    &approval2,
                    approval2.generation.checked_add(1).unwrap(),
                    "approve"
                )
            )
            .is_err()
    );
    assert!(
        control
            .decide(
                &a.caller,
                &f.decision(&a, &approval1, approval1.generation, "reject")
            )
            .is_err()
    );
    assert_eq!(f.digest(), before);
    let mut api = f.api();
    let (other, token) = api.create_principal().unwrap();
    let wrong = api.authenticate(&other, &token).unwrap();
    let before = f.digest();
    assert!(
        control
            .decide(
                &wrong,
                &f.decision(&a, &approval2, approval2.generation, "approve")
            )
            .is_err()
    );
    assert_eq!(f.digest(), before);
    let cancelled = req(
        json!({"v":1,"action":"cancel","operationId":a.op,"controllerEpoch":control.authority.epoch}),
    );
    assert_eq!(
        control.cancel(&a.caller, &cancelled).unwrap().status,
        FlowStatus::Cancelled
    );
    {
        let saved = f.credentials.lock().unwrap();
        api.revoke_principal(&saved.as_ref().unwrap().0).unwrap();
    }
    let before = f.digest();
    assert!(
        control
            .decide(
                &a.caller,
                &f.decision(&a, &approval2, approval2.generation, "approve")
            )
            .is_err()
    );
    assert_eq!(f.digest(), before);
    a.owner.request_stop();
    let _business = bounded(a.owner.wait()).await;
    assert!(a.owner.released());
    f.closed(&a, true);
    assert!(matches!(old_scope.enter(), Err(Error::AgentCancelled)));
    // Interrupted/failed prompts retain actual partial usage; no invented totals.
    let usage = f.store().metering_view(&a.root).unwrap();
    assert_eq!(usage.flow_totals.turns, usage.turns.len() as u64);
    assert!(usage.turns.iter().all(|t| t.node_id != "permit"));
}
