//! Independent marked-Controller candidate tests; execution is candidate-specific.
//! Intended mount: a Windows-only child module of integration::facade unit tests.
//! Positive admission always uses authenticated Integration::start. No Authority,
//! admission SQL, low-level custody override, NoCode Driver or fake D is created.
//! The original four groups retain their prior candidate reports, including
//! native03/native05 reds. Two appended witness-boundary groups are new, unrun
//! drafts; no earlier compile or runtime result qualifies this successor source.

use crate::{
    Error,
    agent_process::plain_model::{Asset, Deployment},
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Integration, StartReceipt},
        marked_owner::Owner,
        mcp_form::{Broker, Prompt},
        native::{PlainAgentHost, PlainAgentSelection},
        question::QuestionPolicy,
        request::Request,
        upgrade,
    },
    store::Store,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap, future::Future, path::PathBuf, sync::Arc, task::Poll, time::Duration,
};
use tokio::sync::{mpsc, oneshot};

fn selected(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed explicit input required"));
    assert!(
        path.is_absolute() && path.is_file(),
        "invalid reviewed input: {name}"
    );
    dunce::canonicalize(path).unwrap()
}

fn schema() -> Value {
    json!({"type":"object","properties":{"choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]})
}

fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

struct Fixture {
    // Keep evidence, including real custody journal, after any assertion failure.
    root: PathBuf,
    db: PathBuf,
    api: Integration,
    caller: Arc<Caller>,
    revision: String,
}

impl Fixture {
    fn new(mode: &str) -> Self {
        assert!(matches!(mode, "replay" | "no_replay"));
        let temp = tempfile::Builder::new()
            .prefix("acpflow-marked-controller-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _retained = temp.keep();
        eprintln!("MARKED_CONTROLLER_TASK_ROOT={}", root.display());
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("public.txt"), b"synthetic public fixture").unwrap();
        let helper = root.join("frozen-launcher.exe");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &helper).unwrap();
        let helper_bytes = std::fs::read(&helper).unwrap();
        let asset = Asset {
            path: helper.to_str().unwrap().into(),
            sha256: format!("{:x}", Sha256::digest(&helper_bytes)),
            bytes: helper_bytes.len() as u64,
        };
        let peer = root.join("independent-question-peer.py");
        std::fs::copy(selected("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        let response_schema = json!({"type":"object","properties":{
            "action":{"type":"string"},"choice":{"type":"string"}},
            "required":["action","choice"],"additionalProperties":false});
        std::fs::write(
            root.join("response.schema.json"),
            serde_json::to_vec(&response_schema).unwrap(),
        )
        .unwrap();
        let definition_path = root.join("flow.json");
        let document = json!({"acpflow_version":"1",
            "flow":{"id":"marked_independent","contract_version":"1","outputs":[
                {"name":"choice","from":"nodes.worker.output.structured.choice"}]},
            "runtimes":{"peer":{"command":selected("M3_PLAIN_ACP_PYTHON"),
                "args":["-I","-B","-u",peer,mode,root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer",
                "permission":"require_approval","workdir_policy":{"deny":["^private/"]},
                "input":{"template":"Choose a synthetic public value."},
                "output_contract":{"structured":"json_final","schema_ref":"response.schema.json"},
                "limits":{"timeout":"30s"}}],
            "edges":[{"id":"start","from":"start","to":"worker"},{"id":"end","from":"worker","to":"end"}]});
        std::fs::write(&definition_path, serde_json::to_vec(&document).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&definition_path).unwrap();
        let db = root.join("engine.db");
        let mut setup = Integration::setup(Store::open(&db).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        let backup = root.join("protected-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
            2
        );
        let selection = PlainAgentSelection::new(BTreeMap::from([(
            "worker".into(),
            Deployment::WindowsJob { launcher: asset },
        )]))
        .unwrap();
        let mut api = Integration::open(&db)
            .unwrap()
            .with_plain_agent_selection(selection)
            .unwrap();
        let policy = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,
            "nodes":{"worker":{"pick":{"non_secret":true,"schema":schema()}}}}))
            .unwrap(),
        )
        .unwrap();
        let revision = api
            .register_interactive_workflow("marked_independent", &definition, &workspace, &policy)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "marked_independent", &revision)
            .unwrap();
        let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
        Self {
            root,
            db,
            api,
            caller,
            revision,
        }
    }
    fn install_host(&mut self) {
        let host = PlainAgentHost::windows_checkpoint(&self.db).unwrap();
        // Replace only local Integration configuration, retaining the same DB and Caller.
        self.api = Integration::open(&self.db)
            .unwrap()
            .with_plain_agent_host_checkpoint(host)
            .unwrap();
    }
    fn start(&mut self) -> crate::Result<StartReceipt> {
        self.api.start(
            &self.caller,
            &request(json!({"v":1,"action":"start",
            "workflow":"marked_independent","revision":self.revision,
            "input":{},"idempotencyKey":"marked-independent-start"})),
        )
    }
    fn trace(&self) -> Vec<Value> {
        match std::fs::read_to_string(self.root.join("trace.jsonl")) {
            Ok(text) => text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("trace unreadable: {error}"),
        }
    }
    fn actual_caller(&self) -> Arc<Caller> {
        Arc::clone(&self.caller)
    }
    async fn launch(&mut self) -> (Arc<Owner>, String, String, mpsc::Receiver<Prompt>) {
        self.install_host();
        let receipt = self.start().unwrap();
        let operation = receipt.view.operation_id.clone();
        let flow = receipt.view.flow_id.clone();
        let caller = self.actual_caller();
        // No fallible preparation/await between genuine Start and registration.
        let owner = Owner::register(
            receipt.controller.expect("actual accepted Controller"),
            caller.clone(),
        )
        .unwrap();
        let (send, receive) = mpsc::channel(1);
        owner
            .start_broker(Broker {
                caller,
                prompts: send,
            })
            .await
            .unwrap();
        (owner, operation, flow, receive)
    }
    fn count(&self, flow: &str, kind: &str) -> usize {
        self.api
            .store
            .events(Some(flow))
            .unwrap()
            .iter()
            .filter(|event| event.kind == kind)
            .count()
    }
    fn pending(&self, operation: &str) -> Value {
        let questions = self.api.questions(&self.caller, operation).unwrap();
        assert_eq!(questions.len(), 1);
        let view = serde_json::to_value(&questions[0]).unwrap();
        assert_eq!(view["kind"], "question");
        assert_eq!(view["status"], "pending");
        assert_eq!(view["attempt"], 1);
        assert_eq!(view["generation"], 1);
        assert_eq!(view["schema"], schema());
        view
    }
    fn answer(&self, operation: &str, view: &Value, generation: Value, choice: &str) -> Request {
        request(
            json!({"v":1,"action":"answer_question","operationId":operation,
            "controllerEpoch":view["controllerEpoch"],"requestId":view["requestId"],
            "generation":generation,"outcome":"accept","data":{"choice":choice}}),
        )
    }
    fn native_closed(&self, owner: &Owner, operation: &str, flow: &str) {
        assert!(
            owner.released(),
            "task join alone must not release a native owner"
        );
        self.api.store.verify_chain().unwrap();
        let launches = self.api.store.agent_launches(flow).unwrap();
        assert!(!launches.is_empty(), "real marked native origin required");
        windows_plain_closed_bindings(&self.api.store, owner, operation, flow, &launches);
        let snapshot = self.api.snapshot(&self.caller, operation).unwrap();
        assert_eq!(
            snapshot.operation.controller_phase,
            crate::integration::facade::ControllerPhase::Detached
        );
        assert!(
            Store::maintenance_lock(self.api.store.database_path(), operation).is_ok(),
            "exact operation lock releases only after D"
        );
    }
    fn fresh_pending_observers(&self, operation: &str, flow: &str, view: &Value) {
        let before_events =
            serde_json::to_value(self.api.store.events(Some(flow)).unwrap()).unwrap();
        let frozen: String = self
            .api
            .store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [flow],
                |row| row.get(0),
            )
            .unwrap();
        let inspect = |store: &Store| -> crate::Result<()> {
            store.verify_chain()?;
            assert_eq!(
                store.flow(flow)?.status,
                crate::state::FlowStatus::WaitingHuman
            );
            assert_eq!(
                store.node(view["nodeId"].as_str().unwrap())?.status,
                crate::state::NodeStatus::AwaitingHuman
            );
            crate::integration::question_storage::verify(&store.connection)?;
            let question: (String, u32, String) = crate::store::sql(store.connection.query_row(
                "SELECT request_id,generation,status FROM integration_questions WHERE request_id=?1",
                [view["requestId"].as_str().unwrap()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ))?;
            assert_eq!(question.0, view["requestId"].as_str().unwrap());
            assert_eq!(u64::from(question.1), view["generation"].as_u64().unwrap());
            assert_eq!(question.2, "pending");
            assert_eq!(
                serde_json::to_value(store.events(Some(flow))?).unwrap(),
                before_events
            );
            let actual_frozen: String = store
                .connection
                .query_row(
                    "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                    [flow],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(actual_frozen, frozen, "frozen source bytes must not change");
            Ok(())
        };
        let read_only = Store::open_read_only(&self.db).unwrap();
        inspect(&read_only).unwrap();
        drop(read_only);
        Store::with_read_only_snapshot(&self.db, inspect).unwrap();
        let ordinary = Store::open(&self.db).unwrap();
        inspect(&ordinary).unwrap();
        drop(ordinary);
        let fresh = Integration::open(&self.db).unwrap();
        inspect(&fresh.store).unwrap();
        assert_eq!(
            fresh
                .snapshot(&self.caller, operation)
                .unwrap()
                .operation
                .status,
            crate::state::FlowStatus::WaitingHuman
        );
        let questions = fresh.questions(&self.caller, operation).unwrap();
        assert_eq!(questions.len(), 1);
        assert_eq!(serde_json::to_value(&questions[0]).unwrap(), *view);
        assert!(
            fresh.store.integration_context.lock().unwrap().is_none(),
            "readable fresh connection must not acquire actor Authority"
        );
        assert_eq!(fresh.store.connection.total_changes(), 0);
        assert!(
            fresh
                .store
                .connection
                .execute(
                    "UPDATE flow_instances SET status=status WHERE id=?1",
                    [flow]
                )
                .is_err(),
            "pure preflight digest must not authorize a target-row write"
        );
        assert_eq!(fresh.store.connection.total_changes(), 0);
        inspect(&fresh.store).unwrap();
        assert_eq!(self.pending(operation), *view);
    }
}

fn missing_and_wrong_capability() {
    let mut missing = Fixture::new("replay");
    let before_flows = missing.api.store.flows().unwrap().len();
    let before_events = missing.api.store.events(None).unwrap().len();
    let before_changes = missing.api.store.connection.total_changes();
    assert!(matches!(missing.start(), Err(Error::PermissionDenied)));
    // SQLite's own connection counter catches admission writes even if rolled back;
    // no test-created admission row or private mutation is needed.
    assert_eq!(missing.api.store.connection.total_changes(), before_changes);
    assert_eq!(missing.api.store.flows().unwrap().len(), before_flows);
    assert_eq!(missing.api.store.events(None).unwrap().len(), before_events);
    assert!(missing.trace().is_empty());
    let other = Fixture::new("replay");
    let wrong = PlainAgentHost::windows_checkpoint(&other.db).unwrap();
    assert!(matches!(
        Integration::open(&missing.db)
            .unwrap()
            .with_plain_agent_host_checkpoint(wrong),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(missing.api.store.flows().unwrap().len(), before_flows);
    assert_eq!(missing.api.store.events(None).unwrap().len(), before_events);
    assert!(missing.trace().is_empty());
    missing.api.store.verify_chain().unwrap();
}

async fn form(receive: &mut mpsc::Receiver<Prompt>) -> Prompt {
    tokio::time::timeout(Duration::from_secs(45), receive.recv())
        .await
        .unwrap()
        .expect("actual broker question")
}
async fn joined(owner: &Owner) -> crate::Result<Value> {
    tokio::time::timeout(Duration::from_secs(45), owner.wait())
        .await
        .unwrap()
}
fn accept(prompt: Prompt) {
    assert_eq!(prompt.params["mode"], "form");
    prompt
        .reply
        .send(json!({"action":"accept","content":{"choice":"alpha"}}))
        .unwrap();
}

#[tokio::test]
async fn independent_marked_real_producer_broker_replay_native_d() {
    let mut fixture = Fixture::new("replay");
    let (owner, operation, flow, mut receive) = fixture.launch().await;
    let prompt = form(&mut receive).await;
    assert_eq!(prompt.operation, operation);
    assert_eq!(prompt.epoch, 1);
    let pending = fixture.pending(&operation);
    assert!(!owner.released());
    assert_eq!(fixture.count(&flow, "QuestionRequested"), 1);
    assert_eq!(fixture.count(&flow, "QuestionAnswered"), 0);
    assert_eq!(fixture.count(&flow, "QuestionConsumed"), 0);
    fixture.fresh_pending_observers(&operation, &flow, &pending);
    // The actual broker form is emitted only after WaitingHuman and cancel ACK.
    // No new capacity observer or pause hook is fabricated here.
    accept(prompt);
    let output = joined(&owner).await.unwrap();
    assert_eq!(output["structuredContent"]["status"], "succeeded");
    assert_eq!(
        output["structuredContent"]["outputs"],
        json!({"choice":"alpha"})
    );
    let trace = fixture.trace();
    let sent = trace
        .iter()
        .filter(|fact| fact["kind"] == "question_sent")
        .collect::<Vec<_>>();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0]["rpc"], sent[1]["rpc"]);
    assert_eq!(sent[0]["logical"], sent[1]["logical"]);
    assert_eq!(
        trace
            .iter()
            .filter(|fact| fact["kind"] == "prompt_started")
            .count(),
        2
    );
    assert_eq!(
        trace
            .iter()
            .filter(|fact| fact["kind"] == "prompt_cancelled")
            .count(),
        1
    );
    let replies = trace
        .iter()
        .filter(|fact| fact["kind"] == "question_reply")
        .collect::<Vec<_>>();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["pending"], true);
    assert_eq!(replies[1]["pending"], false);
    assert_eq!(replies[1]["action"], "accept");
    let events = fixture.api.store.events(Some(&flow)).unwrap();
    let sequence = |kind: &str| events.iter().find(|event| event.kind == kind).unwrap().seq;
    assert!(sequence("QuestionRequested") < sequence("QuestionAnswered"));
    assert!(sequence("QuestionAnswered") < sequence("QuestionConsumed"));
    assert_eq!(fixture.count(&flow, "QuestionAnswered"), 1);
    assert_eq!(fixture.count(&flow, "QuestionConsumed"), 1);
    assert_eq!(fixture.count(&flow, "prompt_dispatch"), 2);
    let usage = fixture
        .api
        .snapshot(&fixture.caller, &operation)
        .unwrap()
        .usage;
    assert_eq!(usage.turns, 2);
    assert_eq!(usage.input_tokens.known_sum, 7);
    assert_eq!(usage.output_tokens.known_sum, 10);
    assert!(usage.input_tokens.complete && usage.output_tokens.complete);
    fixture.native_closed(&owner, &operation, &flow);
    let final_events = fixture.api.store.events(Some(&flow)).unwrap().len();
    let final_trace = fixture.trace();
    owner.confirm_cleanup().await.unwrap();
    assert_eq!(joined(&owner).await.unwrap(), output);
    assert_eq!(
        fixture.api.store.events(Some(&flow)).unwrap().len(),
        final_events
    );
    assert_eq!(fixture.trace(), final_trace);
    assert_eq!(fixture.count(&flow, "prompt_dispatch"), 2);
    fixture.native_closed(&owner, &operation, &flow);
}

#[tokio::test]
async fn independent_marked_capability_and_question_replay_refusals() {
    missing_and_wrong_capability();
    let mut fixture = Fixture::new("no_replay");
    let (owner, operation, flow, mut receive) = fixture.launch().await;
    let result = joined(&owner).await.unwrap();
    // Refusing an unsupported question need not forbid a valid public output.
    assert_eq!(
        result["structuredContent"]["outputs"],
        json!({"choice":"none"})
    );
    assert!(
        receive.recv().await.is_none(),
        "unnegotiated question must not reach outer broker"
    );
    assert!(
        fixture
            .trace()
            .iter()
            .any(|fact| fact["kind"] == "question_refused")
    );
    assert_eq!(fixture.count(&flow, "QuestionRequested"), 0);
    assert_eq!(fixture.count(&flow, "QuestionAnswered"), 0);
    assert_eq!(fixture.count(&flow, "QuestionConsumed"), 0);
    fixture.native_closed(&owner, &operation, &flow);
}

#[tokio::test]
async fn independent_marked_stale_answer_does_not_replace_actual_slot() {
    let mut fixture = Fixture::new("replay");
    let (owner, operation, flow, mut receive) = fixture.launch().await;
    let prompt = form(&mut receive).await;
    let view = fixture.pending(&operation);
    let before = fixture.api.store.events(Some(&flow)).unwrap().len();
    let wrong = fixture.answer(&operation, &view, json!(2), "beta");
    assert!(
        owner
            .control()
            .answer_question(&fixture.caller, &wrong)
            .is_err()
    );
    assert_eq!(fixture.pending(&operation), view);
    assert_eq!(fixture.api.store.events(Some(&flow)).unwrap().len(), before);
    accept(prompt);
    let output = joined(&owner).await.unwrap();
    assert_eq!(
        output["structuredContent"]["outputs"],
        json!({"choice":"alpha"})
    );
    let consumed = fixture.api.store.events(Some(&flow)).unwrap().len();
    let late = fixture.answer(&operation, &view, view["generation"].clone(), "beta");
    assert!(
        owner
            .control()
            .answer_question(&fixture.caller, &late)
            .is_err()
    );
    assert_eq!(
        fixture.api.store.events(Some(&flow)).unwrap().len(),
        consumed
    );
    assert_eq!(fixture.count(&flow, "QuestionAnswered"), 1);
    assert_eq!(fixture.count(&flow, "QuestionConsumed"), 1);
    fixture.native_closed(&owner, &operation, &flow);
}

#[tokio::test]
async fn independent_marked_waiter_and_outer_failure_retain_native_owner() {
    for outer_failure in [false, true] {
        let mut fixture = Fixture::new("replay");
        let (owner, operation, flow, mut receive) = fixture.launch().await;
        let prompt = form(&mut receive).await;
        fixture.pending(&operation);
        assert!(!owner.released());
        assert!(matches!(
            Store::maintenance_lock(fixture.api.store.database_path(), &operation),
            Err(Error::Busy)
        ));
        let waiting_owner = owner.clone();
        let (admitted, admission) = oneshot::channel();
        let waiter = tokio::spawn(async move {
            let mut waiting = Box::pin(waiting_owner.wait());
            std::future::poll_fn(|context| {
                assert!(waiting.as_mut().poll(context).is_pending());
                Poll::Ready(())
            })
            .await;
            admitted.send(()).unwrap();
            waiting.await
        });
        admission.await.unwrap(); // The actual wait future was polled and suspended.
        // Cancelling this waiter is independent of the producer/completion task.
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert!(!owner.released());
        assert!(matches!(
            Store::maintenance_lock(fixture.api.store.database_path(), &operation),
            Err(Error::Busy)
        ));
        let held_prompt = if outer_failure {
            drop(prompt.reply); // Real mapper receive error, not an injected D.
            None
        } else {
            owner.request_stop(); // Existing trusted owner-lifetime cleanup only.
            // Keep the response channel alive so only the explicit stop wakes
            // the completion worker, not a racing outer receiver failure.
            Some(prompt)
        };
        assert!(
            joined(&owner).await.is_err(),
            "lost broker result must not become business success"
        );
        drop(held_prompt);
        fixture.native_closed(&owner, &operation, &flow);
    }
    #[cfg(feature = "test-hooks")]
    {
        use crate::integration::cleanup::authorized_detach::{QuiescingFault, quiescing_fault_for};
        let mut fixture = Fixture::new("replay");
        let (owner, operation, flow, mut receive) = fixture.launch().await;
        let prompt = form(&mut receive).await;
        fixture.pending(&operation);
        // Keep the real form reply alive: the original marked Runtime is idle
        // but natively retained. Terminal drive legally closes native records,
        // so business success is not a valid live-native premise for this case.
        quiescing_fault_for(&operation, QuiescingFault::BlockConfirmation);
        owner.request_stop();
        assert!(matches!(joined(&owner).await, Err(Error::Busy)));
        assert!(!owner.released());
        assert!(matches!(
            Store::maintenance_lock(fixture.api.store.database_path(), &operation),
            Err(Error::Busy)
        ));
        assert_eq!(fixture.count(&flow, "IntegrationDriverQuiescing"), 1);
        assert_eq!(fixture.count(&flow, "IntegrationDriverDetached"), 0);
        let snapshot = fixture.api.snapshot(&fixture.caller, &operation).unwrap();
        assert_eq!(
            snapshot.operation.controller_phase,
            crate::integration::facade::ControllerPhase::Quiescing
        );
        assert_eq!(
            snapshot.operation.status,
            crate::state::FlowStatus::WaitingHuman
        );
        assert_eq!(snapshot.usage.turns, 1);
        let launches = fixture.api.store.agent_launches(&flow).unwrap();
        assert!(!launches.is_empty());
        assert!(launches.iter().any(|launch| !launch.closed));
        let native_nonces = launches
            .iter()
            .map(|launch| launch.nonce.clone())
            .collect::<Vec<_>>();
        let before_trace = fixture.trace();
        let prompt_count = before_trace
            .iter()
            .filter(|fact| fact["kind"] == "prompt_started")
            .count();
        assert_eq!(prompt_count, 1);
        assert_eq!(fixture.count(&flow, "prompt_dispatch"), 1);
        // Resume the exact retained Progress/receipt; never restart broker/Runtime.
        owner.confirm_cleanup().await.unwrap();
        assert!(
            matches!(joined(&owner).await, Err(Error::Busy)),
            "cleanup must preserve the original interrupted broker result"
        );
        drop(prompt);
        fixture.native_closed(&owner, &operation, &flow);
        assert_eq!(fixture.count(&flow, "IntegrationDriverQuiescing"), 1);
        assert_eq!(fixture.count(&flow, "IntegrationDriverDetached"), 1);
        assert_eq!(fixture.count(&flow, "prompt_dispatch"), 1);
        let after_trace = fixture.trace();
        assert_eq!(
            after_trace
                .iter()
                .filter(|fact| fact["kind"] == "prompt_started")
                .count(),
            prompt_count
        );
        assert_eq!(
            after_trace
                .iter()
                .filter(|fact| fact["kind"] == "question_sent")
                .count(),
            1
        );
        let after_launches = fixture.api.store.agent_launches(&flow).unwrap();
        assert_eq!(
            after_launches
                .iter()
                .map(|launch| launch.nonce.clone())
                .collect::<Vec<_>>(),
            native_nonces
        );
        let resumed = fixture.api.snapshot(&fixture.caller, &operation).unwrap();
        assert_eq!(
            resumed.operation.status,
            crate::state::FlowStatus::WaitingHuman
        );
        assert_eq!(resumed.usage.turns, snapshot.usage.turns);
        assert_eq!(
            resumed.usage.input_tokens.known_sum,
            snapshot.usage.input_tokens.known_sum
        );
        assert_eq!(
            resumed.usage.output_tokens.known_sum,
            snapshot.usage.output_tokens.known_sum
        );
    }
}

// These negatives use actual Start/Owner/Control objects. They cannot construct
// RetainedQuestionContinue: its fields/issuer are private to live.rs. Exact
// host/Engine/Authority pointer and one-use-token substitution remain separately
// labelled static source evidence, not an invented runtime witness injection.
#[tokio::test]
async fn independent_retained_question_fresh_and_legacy_observers_cannot_continue() {
    let mut fixture = Fixture::new("replay");
    let (owner, operation, flow, mut receive) = fixture.launch().await;
    let prompt = form(&mut receive).await;
    let view = fixture.pending(&operation);
    let command = fixture.answer(&operation, &view, view["generation"].clone(), "alpha");
    let receipt = owner
        .control()
        .answer_question(&fixture.caller, &command)
        .unwrap();
    assert!(receipt.continuation_required);
    assert_eq!(
        fixture
            .api
            .snapshot(&fixture.caller, &operation)
            .unwrap()
            .operation
            .status,
        crate::state::FlowStatus::Running
    );
    assert_eq!(fixture.count(&flow, "QuestionAnswered"), 1);
    assert_eq!(fixture.count(&flow, "QuestionConsumed"), 0);
    let events = serde_json::to_value(fixture.api.store.events(Some(&flow)).unwrap()).unwrap();
    let trace = fixture.trace();
    let launches = fixture.api.store.agent_launches(&flow).unwrap();
    for legacy_flag in [false, true] {
        let store = Store::open(&fixture.db).unwrap();
        assert!(store.integration_context.lock().unwrap().is_none());
        let engine = crate::engine::Engine::new(store, Arc::new(|_| Ok(())));
        let engine = if legacy_flag {
            engine.with_plain_custody_checkpoint()
        } else {
            engine
        };
        assert!(!engine.has_marked_question_host());
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(45), engine.drive(&flow))
                .await
                .unwrap(),
            Err(Error::PermissionDenied)
        ));
        assert_eq!(
            serde_json::to_value(fixture.api.store.events(Some(&flow)).unwrap()).unwrap(),
            events
        );
        assert_eq!(fixture.trace(), trace);
        assert_eq!(fixture.api.store.agent_launches(&flow).unwrap(), launches);
        assert!(!owner.released());
    }
    // The legitimate owner was never driven by the foreign observer Engine.
    // Keep the actual form alive so cleanup is initiated only by owner lifetime.
    owner.request_stop();
    assert!(joined(&owner).await.is_err());
    drop(prompt);
    fixture.native_closed(&owner, &operation, &flow);
    assert_eq!(fixture.count(&flow, "QuestionConsumed"), 0);
    assert_eq!(fixture.count(&flow, "prompt_dispatch"), 1);
    assert_eq!(
        fixture
            .trace()
            .iter()
            .filter(|fact| fact["kind"] == "prompt_started")
            .count(),
        1
    );
}

fn revoked_owner_native_closed(fixture: &Fixture, owner: &Owner, operation: &str, flow: &str) {
    // Do not use an already revoked Caller to authorize GET/snapshot as D proof.
    assert!(owner.released());
    let store = Store::open_read_only(&fixture.db).unwrap();
    store.verify_chain().unwrap();
    let launches = store.agent_launches(flow).unwrap();
    assert!(!launches.is_empty());
    windows_plain_closed_bindings(&store, owner, operation, flow, &launches);
    let current =
        crate::integration::controller_history::read(&store.connection, operation).unwrap();
    assert_eq!(current.epoch, 1);
    assert_eq!(
        current.phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert!(Store::maintenance_lock(store.database_path(), operation).is_ok());
}

#[tokio::test]
async fn independent_retained_question_real_revocation_cannot_mint_or_reissue() {
    for principal_revocation in [true, false] {
        let mut fixture = Fixture::new("replay");
        let (owner, operation, flow, mut receive) = fixture.launch().await;
        let prompt = form(&mut receive).await;
        let view = fixture.pending(&operation);
        let command = fixture.answer(&operation, &view, view["generation"].clone(), "alpha");
        // Another real authenticated identity in the same installation is a
        // negative caller, never a hand-built substitute for the accepted owner.
        let (other_principal, other_credential) = fixture.api.create_principal().unwrap();
        fixture
            .api
            .allow_workflow(&other_principal, "marked_independent", &fixture.revision)
            .unwrap();
        let other = fixture
            .api
            .authenticate(&other_principal, &other_credential)
            .unwrap();
        let events = serde_json::to_value(fixture.api.store.events(Some(&flow)).unwrap()).unwrap();
        assert!(owner.control().answer_question(&other, &command).is_err());
        assert_eq!(fixture.pending(&operation), view);
        assert_eq!(
            serde_json::to_value(fixture.api.store.events(Some(&flow)).unwrap()).unwrap(),
            events
        );
        if principal_revocation {
            fixture
                .api
                .revoke_principal(&fixture.caller.principal)
                .unwrap();
        } else {
            owner.control().revoke_callbacks();
        }
        assert!(
            owner
                .control()
                .answer_question(&fixture.caller, &command)
                .is_err()
        );
        assert!(!owner.released());
        assert_eq!(fixture.count(&flow, "QuestionAnswered"), 0);
        assert_eq!(fixture.count(&flow, "QuestionConsumed"), 0);
        assert!(matches!(
            Store::maintenance_lock(fixture.api.store.database_path(), &operation),
            Err(Error::Busy)
        ));
        accept(prompt); // Actual outer reply now has no right to continue.
        assert!(joined(&owner).await.is_err());
        revoked_owner_native_closed(&fixture, &owner, &operation, &flow);
        assert_eq!(fixture.count(&flow, "QuestionAnswered"), 0);
        assert_eq!(fixture.count(&flow, "QuestionConsumed"), 0);
        assert_eq!(fixture.count(&flow, "prompt_dispatch"), 1);
        let trace = fixture.trace();
        assert_eq!(
            trace
                .iter()
                .filter(|fact| fact["kind"] == "prompt_started")
                .count(),
            1
        );
        assert_eq!(
            trace
                .iter()
                .filter(|fact| fact["kind"] == "question_sent")
                .count(),
            1
        );
    }
}

fn windows_plain_closed_bindings(
    store: &Store,
    owner: &Owner,
    operation: &str,
    flow: &str,
    launches: &[crate::agent_process::journal::LaunchRecord],
) {
    // Actual retained callback authority must already be fenced. Plain's Windows
    // journal flag is not the Linux/Mac legacy revocation marker. Actual OS/IO
    // revocation and Drained/vacancy are obligations of the existing sealed
    // PlainCleanupReceipt issuer, not proof minted by parsing these records.
    let control = owner.control();
    assert_eq!(
        store.database_path(),
        control.path.as_path(),
        "closure observer must use the actual owner's lock namespace"
    );
    let authority = &control.authority;
    assert!(!authority.live.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(authority.operation, operation);
    assert_eq!(authority.flow, flow);
    assert_eq!(authority.epoch, 1);
    let node = store
        .node(&crate::store::node_instance_id(flow, "worker"))
        .unwrap();
    assert_eq!(node.flow_instance_id, flow);
    assert_eq!(node.node_id, "worker");
    assert_eq!(node.attempt, 1);
    for launch in launches {
        assert!(
            launch.closed,
            "actual purpose-bound Closed remains mandatory"
        );
        assert!(
            !launch.revoked,
            "legacy Revoke is forbidden for Windows Plain"
        );
        let purpose = launch
            .purpose
            .as_ref()
            .expect("marked Plain origin required");
        purpose.validate().unwrap();
        assert_eq!(purpose.operation_id, operation);
        assert_eq!(purpose.root_flow_id, flow);
        assert_eq!(purpose.birth_flow_id, flow);
        assert_eq!(purpose.physical_node_id, node.id);
        assert_eq!(purpose.attempt, node.attempt);
        assert_eq!(purpose.controller_epoch, authority.epoch);
        assert_eq!(launch.birth_node_id, node.id);
        assert_eq!(launch.birth_attempt, purpose.attempt);
        // This API reconstructs the existing authenticated birth; it does not
        // grant launch permission or obtain a fresh native cleanup receipt.
        let historical =
            crate::integration::plain_history::request(&store.connection, purpose, &launch.nonce)
                .unwrap();
        assert_eq!(historical.origin, *purpose);
        assert_eq!(historical.request_hash, launch.request_hash);
        assert_eq!(
            historical.protocol,
            crate::agent_process::plain_protocol::WINDOWS_PROTOCOL
        );
        let ready = launch
            .ready
            .as_ref()
            .expect("actual Runtime has authenticated Ready")
            .plain()
            .unwrap();
        assert_eq!(
            ready.protocol,
            crate::agent_process::plain_protocol::WINDOWS_PROTOCOL
        );
        assert_eq!(ready.nonce, launch.nonce);
        assert_eq!(ready.purpose, *purpose);
    }
}
