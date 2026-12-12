//! Independently authored Linux L4 finite question/cancellation candidate, R1.
//! Mount inside integration as cfg(test,Linux); both native cases are ignored.
//! Positive authority is always normal authenticated Start-created Controller.
//! No SQL fixture, forged receipt/Authority/Joined, sleeps or product hooks.
#![cfg(all(test, target_os = "linux", feature = "integration"))]

use crate::{
    Error,
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, ControllerPhase, Integration},
        marked_owner::Owner,
        plain_host_file::PlainHostFile,
        question::QuestionPolicy,
        request::Request,
        upgrade,
    },
    state::{FlowStatus, NodeStatus},
    store::Store,
    vault::private_file::PrivateFile,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::oneshot;

const WORKFLOW: &str = "linux_l4_independent";

fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed explicit asset required"));
    assert!(
        path.is_absolute(),
        "absolute reviewed asset required: {name}"
    );
    path.canonicalize().unwrap()
}
fn protected(path: &Path) {
    let metadata = path.symlink_metadata().unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), 1000);
    assert_eq!(metadata.mode() & 0o077, 0);
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn schema() -> Value {
    json!({"type":"object","properties":{"choice":{"type":"string",
        "enum":["alpha","beta"]}},"required":["choice"]})
}
fn unique(events: &[crate::event::Event], kind: &str) -> i64 {
    let found = events
        .iter()
        .filter(|event| event.kind == kind)
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "exact durable {kind}");
    found[0].seq
}
fn count(events: &[crate::event::Event], kind: &str) -> usize {
    events.iter().filter(|event| event.kind == kind).count()
}
fn encoded(events: &[crate::event::Event]) -> Vec<String> {
    events
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<Vec<_>>>()
        .unwrap()
}

struct Lab {
    root: PathBuf,
    database: PathBuf,
    api: Integration,
    caller: Arc<Caller>,
    revision: String,
}
enum DriveCommand {
    Continue(Request),
    FinishCancelled,
}
struct Running {
    owner: Arc<Owner>,
    operation: String,
    flow: String,
    paused: oneshot::Receiver<FlowStatus>,
    command: oneshot::Sender<DriveCommand>,
}
impl Lab {
    fn new(label: &str) -> Self {
        assert_eq!(unsafe { libc::getuid() }, 1000);
        assert_eq!(unsafe { libc::geteuid() }, 1000);
        assert_eq!(unsafe { libc::getgid() }, 1000);
        assert_eq!(unsafe { libc::getegid() }, 1000);
        let parent = setting("M3_LINUX_PRIVATE_ROOT");
        let index = setting("M3_LINUX_ROOT_INDEX");
        protected(&parent);
        protected(&index);
        let root = parent.join(format!(
            "linux-l4-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        PrivateFile::create_directory(&root).unwrap();
        std::fs::write(
            index.join(format!(
                "{}.json",
                root.file_name().unwrap().to_str().unwrap()
            )),
            serde_json::to_vec(&json!({"root":root,"case":label})).unwrap(),
        )
        .unwrap();
        eprintln!("LINUX_L4_INDEPENDENT_ROOT={}", root.display());
        let workspace = root.join("workspace");
        let private = root.join("protected");
        PrivateFile::create_directory(&workspace).unwrap();
        PrivateFile::create_directory(&private).unwrap();
        let launcher = root.join("frozen-launcher");
        std::fs::copy(setting("M3_LINUX_LAUNCHER"), &launcher).unwrap();
        assert_ne!(launcher.metadata().unwrap().permissions().mode() & 0o111, 0);
        let peer = root.join("question-peer.py");
        std::fs::copy(setting("M3_LINUX_L4_QUESTION_PEER"), &peer).unwrap();
        let python = setting("M3_LINUX_L4_PYTHON");
        assert!(python.is_file());
        let cgroup_root = setting("M3_LINUX_CGROUP_ROOT");
        std::fs::write(
            root.join("output.schema.json"),
            serde_json::to_vec(&json!({
            "type":"object","properties":{"action":{"type":"string"},
                "choice":{"type":"string"}},"required":["action","choice"],
            "additionalProperties":false}))
            .unwrap(),
        )
        .unwrap();
        let definition_path = root.join("flow.json");
        std::fs::write(&definition_path, serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1",
                "outputs":[{"name":"choice","from":"nodes.worker.output.structured.choice"}]},
            "runtimes":{"actual":{"command":python,"args":["-I","-B","-u",peer,
                "replay",root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"actual",
                "permission":"require_approval","input":{"template":"Choose a synthetic public value."},
                "output_contract":{"structured":"json_final","schema_ref":"output.schema.json"},
                "limits":{"timeout":"30s"}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"end","from":"worker","to":"end"}]
        })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&definition_path).unwrap();
        let database = root.join("actual.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        assert_eq!(
            upgrade::guard2(&database, &private.join("before-guard2.db")).unwrap(),
            2
        );
        let host_path = private.join("host.json");
        PlainHostFile::create_linux_qualification(
            &host_path,
            &database,
            "worker",
            &launcher,
            &cgroup_root,
        )
        .unwrap();
        let declaration = PlainHostFile::read_linux_qualification(&host_path).unwrap();
        declaration
            .validate_registration(&definition, &workspace)
            .unwrap();
        let mut api = Integration::open(&database)
            .unwrap()
            .with_plain_agent_selection(declaration.selection().unwrap())
            .unwrap();
        let policy = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,
            "nodes":{"worker":{"pick":{"non_secret":true,"schema":schema()}}}}))
            .unwrap(),
        )
        .unwrap();
        let revision = api
            .register_interactive_workflow(WORKFLOW, &definition, &workspace, &policy)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
        let host = declaration
            .capability_linux_qualification(&api.store)
            .unwrap();
        api = Integration::open(&database)
            .unwrap()
            .with_plain_agent_host(host)
            .unwrap();
        Self {
            root,
            database,
            api,
            caller,
            revision,
        }
    }
    async fn launch(&mut self) -> Running {
        let receipt = self
            .api
            .start(
                &self.caller,
                &request(json!({"v":1,"action":"start",
            "workflow":WORKFLOW,"revision":self.revision,"input":{},
            "idempotencyKey":"independent-linux-l4-once"})),
            )
            .unwrap();
        let operation = receipt.view.operation_id.clone();
        let flow = receipt.view.flow_id.clone();
        // Register actual accepted custody before any preparation or await.
        let owner = Owner::register(
            receipt.controller.expect("Start-created Controller"),
            self.caller.clone(),
        )
        .unwrap();
        let caller = self.caller.clone();
        let (paused_send, paused) = oneshot::channel();
        let (command, command_receive) = oneshot::channel();
        owner.start_producer(Arc::new(|_| Ok(())), None, move |mut live, _path| async move {
            let initial = live.drive_initial().await?;
            // A finite transport notification of an actual returned outcome,
            // not an injected checkpoint or observation of a private semaphore.
            paused_send.send(initial.status).map_err(|_| Error::Busy)?;
            let outcome = match command_receive.await.map_err(|_| Error::Busy)? {
                DriveCommand::Continue(command) => live.continue_operation(&caller, &command).await?,
                DriveCommand::FinishCancelled => live.finish_cancelled().await?,
            };
            Ok(json!({"status":outcome.status,"output":outcome.output.map(|output| output.structured)}))
        }).await.unwrap();
        Running {
            owner,
            operation,
            flow,
            paused,
            command,
        }
    }
    fn trace(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.join("trace.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn events(&self, flow: &str) -> Vec<crate::event::Event> {
        self.api.store.events(Some(flow)).unwrap()
    }
    fn pending(&self, operation: &str) -> Value {
        let questions = self.api.questions(&self.caller, operation).unwrap();
        assert_eq!(questions.len(), 1);
        let view = serde_json::to_value(&questions[0]).unwrap();
        assert_eq!(view["status"], "pending");
        assert_eq!(view["kind"], "question");
        assert_eq!(view["attempt"], 1);
        assert_eq!(view["generation"], 1);
        assert_eq!(view["controllerEpoch"], 1);
        assert_eq!(view["schema"], schema());
        view
    }
    fn answer(&self, operation: &str, view: &Value) -> Request {
        request(
            json!({"v":1,"action":"answer_question","operationId":operation,
            "controllerEpoch":view["controllerEpoch"],"requestId":view["requestId"],
            "generation":view["generation"],"outcome":"accept","data":{"choice":"alpha"}}),
        )
    }
    fn assert_wait(&self, owner: &Owner, operation: &str, flow: &str) {
        assert!(!owner.released());
        assert!(owner.control().authority.live.load(Ordering::Acquire));
        assert!(Store::maintenance_lock(&self.database, operation).is_err());
        let snapshot = self.api.snapshot(&self.caller, operation).unwrap();
        assert_eq!(snapshot.operation.status, FlowStatus::WaitingHuman);
        assert_eq!(snapshot.operation.controller_phase, ControllerPhase::Active);
        assert!(snapshot.output.is_none());
        let node = self
            .api
            .store
            .node(&crate::store::node_instance_id(flow, "worker"))
            .unwrap();
        assert_eq!(node.status, NodeStatus::AwaitingHuman);
        assert_eq!(node.attempt, 1);
        let events = self.events(flow);
        assert_eq!(count(&events, "QuestionRequested"), 1);
        assert_eq!(count(&events, "QuestionAnswered"), 0);
        assert_eq!(count(&events, "QuestionConsumed"), 0);
        assert_eq!(count(&events, "prompt_dispatch"), 1);
        assert_eq!(count(&events, "NodeComplete"), 0);
        assert_eq!(count(&events, "AgentLaunchClosed"), 0);
        assert_eq!(count(&events, "IntegrationDriverQuiescing"), 0);
        assert_eq!(count(&events, "IntegrationDriverDetached"), 0);
        assert!(unique(&events, "QuestionRequested") < unique(&events, "cancel_sent"));
        let trace = self.trace();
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
                .filter(|fact| fact["kind"] == "prompt_cancelled")
                .count(),
            1
        );
        let replies = trace
            .iter()
            .filter(|fact| fact["kind"] == "question_reply")
            .collect::<Vec<_>>();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["pending"], true);
        assert_eq!(replies[0]["action"], "cancel");
        assert_eq!(snapshot.usage.turns, 1);
        assert_eq!(snapshot.usage.input_tokens.known_sum, 2);
        assert_eq!(snapshot.usage.output_tokens.known_sum, 3);
        assert!(snapshot.usage.input_tokens.complete && snapshot.usage.output_tokens.complete);
        let actual = events
            .iter()
            .filter(|event| {
                event.kind == "usage_update" && event.payload["source"] == "interrupted_prompt"
            })
            .collect::<Vec<_>>();
        assert_eq!(actual.len(), 1);
        assert!(unique(&events, "cancel_sent") < actual[0].seq);
        let launches = self.api.store.agent_launches(flow).unwrap();
        assert_eq!(launches.len(), 1);
        assert!(launches[0].authorized && !launches[0].closed && !launches[0].revoked);
        self.api.store.verify_chain().unwrap();
        crate::integration::question_storage::verify(&self.api.store.connection).unwrap();
    }
    fn assert_closed(&self, owner: &Owner, operation: &str, flow: &str) {
        assert!(owner.released());
        assert!(!owner.control().authority.live.load(Ordering::Acquire));
        assert!(crate::integration::marked_owner::incurred(&self.caller).is_empty());
        let lock = Store::maintenance_lock(&self.database, operation).unwrap();
        drop(lock);
        let snapshot = self.api.snapshot(&self.caller, operation).unwrap();
        assert_eq!(
            snapshot.operation.controller_phase,
            ControllerPhase::Detached
        );
        self.api.store.verify_chain().unwrap();
        crate::integration::question_storage::verify(&self.api.store.connection).unwrap();
        let events = self.events(flow);
        let q = unique(&events, "IntegrationDriverQuiescing");
        let d = unique(&events, "IntegrationDriverDetached");
        assert!(q < d);
        let launches = self.api.store.agent_launches(flow).unwrap();
        assert!(!launches.is_empty());
        assert_eq!(count(&events, "AgentLaunchClosed"), launches.len());
        assert_eq!(count(&events, "AgentLaunchRevoked"), 0);
        for launch in launches {
            assert!(launch.authorized && launch.closed && !launch.revoked);
            let purpose = launch.purpose.as_ref().expect("actual marked purpose");
            purpose.validate().unwrap();
            assert_eq!(purpose.operation_id, operation);
            assert_eq!(purpose.root_flow_id, flow);
            assert_eq!(purpose.birth_flow_id, flow);
            assert_eq!(
                purpose.physical_node_id,
                crate::store::node_instance_id(flow, "worker")
            );
            assert_eq!(purpose.attempt, 1);
            assert_eq!(purpose.controller_epoch, 1);
            let ready = launch.ready.as_ref().unwrap().plain().unwrap();
            ready.validate().unwrap();
            assert_eq!(
                ready.protocol,
                crate::agent_process::plain_protocol::LINUX_PROTOCOL
            );
            assert_eq!(ready.nonce, launch.nonce);
            assert_eq!(ready.purpose, *purpose);
            let historical = crate::integration::plain_history::request(
                &self.api.store.connection,
                purpose,
                &launch.nonce,
            )
            .unwrap();
            assert_eq!(historical.origin, *purpose);
            assert_eq!(historical.request_hash, launch.request_hash);
            assert_eq!(
                historical.protocol,
                crate::agent_process::plain_protocol::LINUX_PROTOCOL
            );
            let close = events
                .iter()
                .find(|event| event.event_id == format!("agent:{}:AgentLaunchClosed", launch.nonce))
                .unwrap();
            assert!(close.seq < d);
        }
    }
}

async fn joined(owner: &Owner) -> Value {
    tokio::time::timeout(Duration::from_secs(45), owner.wait())
        .await
        .expect("bounded actual producer/native/Q/D completion")
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed delegated Linux native environment"]
async fn independent_linux_l4_real_question_answer_then_explicit_retained_continue() {
    let mut lab = Lab::new("answer-continue");
    let Running {
        owner,
        operation,
        flow,
        paused,
        command,
    } = lab.launch().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(45), paused)
            .await
            .unwrap()
            .unwrap(),
        FlowStatus::WaitingHuman
    );
    lab.assert_wait(&owner, &operation, &flow);
    let pending = lab.pending(&operation);
    let answer = lab.answer(&operation, &pending);
    let control = owner.control();
    let receipt = control.answer_question(&lab.caller, &answer).unwrap();
    let receipt_value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(receipt_value["outcome"], "accept");
    assert_eq!(receipt_value["hasData"], true);
    assert_eq!(receipt_value["continuationRequired"], true);
    let after_answer = lab.events(&flow);
    assert_eq!(count(&after_answer, "prompt_dispatch"), 1);
    assert_eq!(count(&after_answer, "QuestionAnswered"), 1);
    assert_eq!(count(&after_answer, "QuestionResumed"), 0);
    assert_eq!(count(&after_answer, "QuestionConsumed"), 0);
    assert_eq!(count(&after_answer, "NodeComplete"), 0);
    let paused_trace = lab.trace();
    assert_eq!(
        serde_json::to_value(control.answer_question(&lab.caller, &answer).unwrap()).unwrap(),
        receipt_value
    );
    assert_eq!(encoded(&lab.events(&flow)), encoded(&after_answer));
    assert_eq!(
        lab.trace(),
        paused_trace,
        "answer receipt alone must not dispatch"
    );
    assert!(!owner.released());
    command
        .send(DriveCommand::Continue(request(
            json!({"v":1,"action":"continue",
        "operationId":operation,"controllerEpoch":1}),
        )))
        .unwrap_or_else(|_| panic!("actual producer unavailable"));
    let result = joined(&owner).await;
    assert_eq!(
        result,
        json!({"status":"succeeded","output":{"choice":"alpha"}})
    );
    let events = lab.events(&flow);
    let requested = unique(&events, "QuestionRequested");
    let answered = unique(&events, "QuestionAnswered");
    let resumed = unique(&events, "QuestionResumed");
    let consumed = unique(&events, "QuestionConsumed");
    let complete = unique(&events, "NodeComplete");
    let prompts = events
        .iter()
        .filter(|event| event.kind == "prompt_dispatch")
        .collect::<Vec<_>>();
    assert_eq!(prompts.len(), 2);
    assert_ne!(prompts[0].payload["turn_id"], prompts[1].payload["turn_id"]);
    for prompt in &prompts {
        assert_eq!(
            prompt.node_instance_id.as_deref(),
            Some(pending["nodeId"].as_str().unwrap())
        );
        assert_eq!(prompt.payload["attempt"], 1);
    }
    assert!(prompts[0].seq < requested && requested < answered && answered < resumed);
    assert!(resumed < prompts[1].seq && prompts[1].seq < consumed && consumed < complete);
    let trace = lab.trace();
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
    let sent = trace
        .iter()
        .filter(|fact| fact["kind"] == "question_sent")
        .collect::<Vec<_>>();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0]["rpc"], sent[1]["rpc"]);
    assert_eq!(sent[0]["logical"], sent[1]["logical"]);
    let replies = trace
        .iter()
        .filter(|fact| fact["kind"] == "question_reply")
        .collect::<Vec<_>>();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["pending"], true);
    assert_eq!(replies[1]["pending"], false);
    assert_eq!(replies[1]["action"], "accept");
    let snapshot = lab.api.snapshot(&lab.caller, &operation).unwrap();
    assert_eq!(snapshot.operation.status, FlowStatus::Succeeded);
    assert_eq!(
        snapshot.output.as_ref().unwrap().structured,
        json!({"choice":"alpha"})
    );
    assert_eq!(snapshot.usage.turns, 2);
    assert_eq!(snapshot.usage.input_tokens.known_sum, 7);
    assert_eq!(snapshot.usage.output_tokens.known_sum, 10);
    assert!(snapshot.usage.input_tokens.complete && snapshot.usage.output_tokens.complete);
    assert_eq!(count(&events, "usage_update"), 4);
    let actual = events
        .iter()
        .filter(|event| event.kind == "usage_update" && event.payload["source"] != "pending_turn")
        .collect::<Vec<_>>();
    assert_eq!(actual.len(), 2);
    assert_eq!(actual[0].payload["source"], "interrupted_prompt");
    assert_eq!(actual[1].payload["source"], "prompt_response");
    for (report, prompt) in actual.iter().zip(&prompts) {
        assert_eq!(report.node_instance_id, prompt.node_instance_id);
        assert_eq!(report.payload["attempt"], prompt.payload["attempt"]);
        assert_eq!(report.payload["turn_id"], prompt.payload["turn_id"]);
        assert!(prompt.seq < report.seq);
    }
    lab.assert_closed(&owner, &operation, &flow);
    let final_events = encoded(&lab.events(&flow));
    let final_trace = lab.trace();
    let final_usage = serde_json::to_value(&snapshot.usage).unwrap();
    owner.confirm_cleanup().await.unwrap();
    assert_eq!(joined(&owner).await, result);
    let fresh = Integration::open(&lab.database).unwrap();
    assert_eq!(
        serde_json::to_value(fresh.snapshot(&lab.caller, &operation).unwrap().usage).unwrap(),
        final_usage
    );
    assert_eq!(encoded(&lab.events(&flow)), final_events);
    assert_eq!(lab.trace(), final_trace);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed delegated Linux native environment"]
async fn independent_linux_l4_cancel_waiting_invalidates_answer_without_restart() {
    let mut lab = Lab::new("cancel-waiting");
    let Running {
        owner,
        operation,
        flow,
        paused,
        command,
    } = lab.launch().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(45), paused)
            .await
            .unwrap()
            .unwrap(),
        FlowStatus::WaitingHuman
    );
    lab.assert_wait(&owner, &operation, &flow);
    let pending = lab.pending(&operation);
    let stale_answer = lab.answer(&operation, &pending);
    let control = owner.control();
    let cancelled = control
        .cancel(
            &lab.caller,
            &request(json!({"v":1,"action":"cancel",
        "operationId":operation,"controllerEpoch":1})),
        )
        .unwrap();
    assert_eq!(cancelled.status, FlowStatus::Cancelled);
    assert!(!owner.released(), "cancel receipt is not native/D closure");
    let before_stale = encoded(&lab.events(&flow));
    let waiting_trace = lab.trace();
    assert!(control.answer_question(&lab.caller, &stale_answer).is_err());
    assert_eq!(encoded(&lab.events(&flow)), before_stale);
    assert_eq!(lab.trace(), waiting_trace);
    assert!(Store::maintenance_lock(&lab.database, &operation).is_err());
    let questions = lab.api.questions(&lab.caller, &operation).unwrap();
    assert!(questions.iter().all(|view| view.status != "pending"));
    command
        .send(DriveCommand::FinishCancelled)
        .unwrap_or_else(|_| panic!("actual producer unavailable"));
    let result = joined(&owner).await;
    assert_eq!(result, json!({"status":"cancelled","output":null}));
    let events = lab.events(&flow);
    assert_eq!(count(&events, "prompt_dispatch"), 1);
    assert_eq!(count(&events, "QuestionRequested"), 1);
    assert_eq!(count(&events, "QuestionAnswered"), 0);
    assert_eq!(count(&events, "QuestionResumed"), 0);
    assert_eq!(count(&events, "QuestionConsumed"), 0);
    assert_eq!(count(&events, "NodeComplete"), 0);
    assert!(unique(&events, "QuestionRequested") < unique(&events, "CancelRequested"));
    let turns = events
        .iter()
        .filter(|event| event.kind == "prompt_dispatch")
        .map(|event| event.payload["turn_id"].as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(turns.len(), 1);
    let trace = lab.trace();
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
    assert_eq!(
        trace
            .iter()
            .filter(|fact| fact["kind"] == "prompt_cancelled")
            .count(),
        1
    );
    assert!(
        trace
            .iter()
            .filter(|fact| fact["kind"] == "question_reply")
            .all(|fact| fact["pending"] == true)
    );
    let snapshot = lab.api.snapshot(&lab.caller, &operation).unwrap();
    assert_eq!(snapshot.operation.status, FlowStatus::Cancelled);
    assert!(snapshot.output.is_none());
    assert_eq!(snapshot.usage.turns, 1);
    assert_eq!(snapshot.usage.input_tokens.known_sum, 2);
    assert_eq!(snapshot.usage.output_tokens.known_sum, 3);
    assert!(snapshot.usage.input_tokens.complete && snapshot.usage.output_tokens.complete);
    lab.assert_closed(&owner, &operation, &flow);
    let final_events = encoded(&lab.events(&flow));
    let final_trace = lab.trace();
    assert!(control.answer_question(&lab.caller, &stale_answer).is_err());
    assert_eq!(encoded(&lab.events(&flow)), final_events);
    owner.confirm_cleanup().await.unwrap();
    assert_eq!(joined(&owner).await, result);
    assert_eq!(encoded(&lab.events(&flow)), final_events);
    assert_eq!(lab.trace(), final_trace);
}
