#![cfg(all(windows, feature = "integration"))]
//! Independent public ACP JSON-lines/native producer acceptance; not executed.
//! Official pinned ACP5.2/schema1.17 v1 wire shapes; no production parser Oracle.
//! Four groups only, each120s/whole600s in the reviewed outer owning-Job runner.
//! Only own earlier MCP fixture setup is reused; ACP reader/assertions are new.
//! Public CLI cannot inject Q/D uncertainty or retained-after-D: contract4.1/5.1
//! barrier/expired-cursor/all-surface fault qualification requires separate real
//! library-IO+existing-hook tests. These ordinary cases do not claim that proof.

use acpflow::{
    integration::{profile::LaunchProfile, upgrade},
    store::Store,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, VecDeque},
    ffi::OsString,
    path::PathBuf,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::mpsc,
    task::JoinHandle,
};

const WAIT: Duration = Duration::from_secs(45);
const META: &str = "acpflow/integration";

fn selected(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed explicit input required"));
    assert!(
        path.is_absolute() && path.is_file(),
        "missing reviewed input"
    );
    dunce::canonicalize(path).unwrap()
}

async fn bootstrap(args: Vec<OsString>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-acp"));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(
        Duration::from_secs(20),
        command.spawn().unwrap().wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    // Never dump profile/credential material or raw bootstrap errors.
    assert!(
        output.status.success(),
        "trusted public CLI bootstrap refused"
    );
}

struct Fixture {
    root: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    host: PathBuf,
}
impl Fixture {
    async fn new(mode: &str) -> Self {
        Self::new_shape(mode, false).await
    }
    async fn new_shape(mode: &str, approval_gate: bool) -> Self {
        assert!(matches!(mode, "replay" | "no_replay"));
        let directory = tempfile::Builder::new()
            .prefix("acpflow-public-plain-acp-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(directory.path()).unwrap();
        let _retained = directory.keep();
        eprintln!("PLAIN_ACP_TASK_ROOT={}", root.display());
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(
            workspace.join("public.txt"),
            b"synthetic independent public input",
        )
        .unwrap();
        let helper = root.join("launcher.exe");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &helper).unwrap();
        let peer = root.join("question-peer.py");
        std::fs::copy(selected("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        let db = root.join("engine.db");
        let mut store = Store::open(&db).unwrap();
        store.enable_integration().unwrap();
        store.enable_integration_questions().unwrap();
        drop(store);
        let backup = root.join("private-backup");
        LaunchProfile::create_directory(&backup).unwrap();
        assert_eq!(upgrade::guard2(&db, &backup.join("before.db")).unwrap(), 2);
        let protected = root.join("protected");
        LaunchProfile::create_directory(&protected).unwrap();
        let host = protected.join("host.json");
        let profile = protected.join("profile.json");
        let schema = json!({"type":"object","properties":{"choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]});
        let questions = root.join("questions.json");
        std::fs::write(
            &questions,
            serde_json::to_vec(
                &json!({"v":1,"nodes":{"worker":{"pick":{"non_secret":true,"schema":schema}}}}),
            )
            .unwrap(),
        )
        .unwrap();
        std::fs::write(root.join("response.schema.json"),serde_json::to_vec(&json!({"type":"object","properties":{"action":{"type":"string"},"choice":{"type":"string"}},"required":["action","choice"],"additionalProperties":false})).unwrap()).unwrap();
        let definition = root.join("flow.json");
        let mut document = json!({"acpflow_version":"1",
          "flow":{"id":"public_marked_independent","contract_version":"1","input_schema":{"type":"object","required":["permit"],"properties":{"permit":{"type":"boolean"}},"additionalProperties":false},"outputs":[{"name":"choice","from":"nodes.worker.output.structured.choice"}]},
          "runtimes":{"peer":{"command":selected("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",peer,mode,root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
          "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval","workdir_policy":{"deny":["^private/"]},"input":{"template":"Choose a synthetic public value."},"output_contract":{"structured":"json_final","schema_ref":"response.schema.json"},"limits":{"timeout":"30s"}}],
          "edges":[{"id":"start","from":"start","to":"worker"},{"id":"end","from":"worker","to":"end"}]});
        if approval_gate {
            let agent = document["nodes"][0].clone();
            document["nodes"] = json!([
                {"id":"ticket","type":"approval","input":{"template":"Reject this synthetic ticket to bypass the Agent."},"approve_edge":"ticket-yes","reject_edge":"ticket-no"},
                {"id":"route","type":"gate","input":{"source":"nodes.ticket.output"},"default_edge":"bypass"},agent]);
            document["edges"] = json!([
                {"id":"entry","from":"start","to":"ticket"},
                {"id":"ticket-yes","from":"ticket","to":"route"},
                {"id":"ticket-no","from":"ticket","to":"route"},
                {"id":"work","from":"route","to":"worker","when":"structured.approved == true"},
                {"id":"bypass","from":"route","to":"end"},
                {"id":"done","from":"worker","to":"end"}]);
            document["flow"]["outputs"] =
                json!([{"name":"approved","from":"nodes.ticket.output.structured.approved"}]);
        }
        std::fs::write(&definition, serde_json::to_vec(&document).unwrap()).unwrap();
        bootstrap(vec![
            "plain-host".into(),
            "--db".into(),
            db.clone().into_os_string(),
            "--node".into(),
            "worker".into(),
            "--launcher".into(),
            helper.into_os_string(),
            "--out".into(),
            host.clone().into_os_string(),
        ])
        .await;
        bootstrap(vec![
            "init".into(),
            "--db".into(),
            db.clone().into_os_string(),
            "--profile".into(),
            profile.clone().into_os_string(),
            "--definition".into(),
            definition.into_os_string(),
            "--workspace".into(),
            workspace.into_os_string(),
            "--workflow".into(),
            "public_marked_independent".into(),
            "--interaction".into(),
            "general_input".into(),
            "--questions".into(),
            questions.into_os_string(),
            "--plain-agent-host".into(),
            host.clone().into_os_string(),
        ])
        .await;
        Self {
            root,
            db,
            profile,
            host,
        }
    }
    fn trace(&self) -> Vec<Value> {
        match std::fs::read_to_string(self.root.join("trace.jsonl")) {
            Ok(text) => text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("synthetic trace unreadable: {error}"),
        }
    }
    fn scalar(&self, sql: &str) -> i64 {
        self.reader().query_row(sql, [], |row| row.get(0)).unwrap()
    }
    fn reader(&self) -> rusqlite::Connection {
        Store::open_read_only(&self.db)
            .unwrap()
            .verify_chain()
            .unwrap();
        rusqlite::Connection::open_with_flags(&self.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
    }
    fn events(&self) -> Value {
        serde_json::to_value(
            Store::open_read_only(&self.db)
                .unwrap()
                .events(None)
                .unwrap(),
        )
        .unwrap()
    }
    fn count(&self, kind: &str) -> usize {
        Store::open_read_only(&self.db)
            .unwrap()
            .events(None)
            .unwrap()
            .iter()
            .filter(|event| event.kind == kind)
            .count()
    }
    fn completed(&self, operation: &str, flow: &str) {
        let store = Store::open_read_only(&self.db).unwrap();
        store.verify_chain().unwrap();
        let launches = store.agent_launches(flow).unwrap();
        assert!(!launches.is_empty());
        for launch in launches {
            assert!(launch.closed);
            assert!(!launch.revoked);
            let purpose = launch.purpose.as_ref().expect("actual Plain purpose");
            purpose.validate().unwrap();
            assert_eq!(purpose.operation_id, operation);
            assert_eq!(purpose.root_flow_id, flow);
            assert_eq!(purpose.birth_flow_id, flow);
            assert_eq!(purpose.physical_node_id, format!("{flow}:worker"));
            assert_eq!(purpose.attempt, 1);
            assert_eq!(purpose.controller_epoch, 1);
            let ready = launch.ready.as_ref().unwrap().plain().unwrap();
            assert_eq!(ready.protocol, "agent-plain-v1/windows-job-v1");
            assert_eq!(ready.nonce, launch.nonce);
            assert_eq!(&ready.purpose, purpose);
        }
        let phase: (i64, String) = self
            .reader()
            .query_row(
                "SELECT epoch,phase FROM integration_controllers WHERE operation_id=?1",
                [operation],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(phase, (1, "detached".into()));
        let events = store.events(Some(flow)).unwrap();
        let detached = events
            .iter()
            .filter(|event| event.kind == "IntegrationDriverDetached")
            .collect::<Vec<_>>();
        assert_eq!(detached.len(), 1);
        assert_eq!(detached[0].payload["operation_id"], operation);
        assert_eq!(detached[0].payload["controller_epoch"], 1);
        // External CLI tests observe authenticated persisted closure/history;
        // they cannot mint the original typed native receipt or Owner authority.
    }
    fn only_operation(&self) -> (String, String) {
        assert_eq!(
            self.scalar("SELECT COUNT(*) FROM integration_operations"),
            1
        );
        self.reader()
            .query_row(
                "SELECT operation_id,flow_id FROM integration_operations",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }
}

struct Client {
    child: Child,
    input: Option<ChildStdin>,
    frames: mpsc::Receiver<Value>,
    reader: JoinHandle<()>,
    saved: VecDeque<Value>,
    forms: Vec<Value>,
    seen: Vec<Value>,
    session: String,
    workflow: String,
    revision: String,
    serial: u64,
}
impl Client {
    async fn open(fixture: &Fixture, host: bool, interactions: bool) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-acp"));
        command.arg("serve").arg("--profile").arg(&fixture.profile);
        if host {
            command.arg("--plain-agent-host").arg(&fixture.host);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // All CLI/native descendants inherit the reviewed outer owning Job.
        // No breakaway, replacement Job, process inventory or provider is used.
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (sender, frames) = mpsc::channel(64);
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                assert!(line.len() <= 1024 * 1024);
                let value: Value = serde_json::from_str(&line).expect("non-JSON ACP stdout");
                assert_eq!(value["jsonrpc"], "2.0");
                assert!(value.is_object());
                if sender.send(value).await.is_err() {
                    break;
                }
            }
        });
        let mut client = Self {
            child,
            input,
            frames,
            reader,
            saved: VecDeque::new(),
            forms: Vec::new(),
            seen: Vec::new(),
            session: String::new(),
            workflow: String::new(),
            revision: String::new(),
            serial: 0,
        };
        let capabilities = if interactions {
            json!({"elicitation":{"form":{}}})
        } else {
            json!({})
        };
        let initialized = client.rpc("initialize", json!({"protocolVersion":1,
            "clientCapabilities":capabilities,"clientInfo":{"name":"independent-plain-acp","version":"1"},
            "_meta":{META:{"v":1,"workflowApproval":true,"explicitContinue":true,
                "toolPermissions":true,"interactions":interactions}}})).await;
        assert!(initialized.get("error").is_none());
        assert_eq!(initialized["result"]["protocolVersion"], 1);
        let catalog = initialized["result"]["_meta"][META]["catalog"]
            .as_array()
            .unwrap();
        assert_eq!(catalog.len(), 1);
        client.workflow = catalog[0]["workflow"].as_str().unwrap().into();
        client.revision = catalog[0]["revision"].as_str().unwrap().into();
        if host {
            assert_eq!(
                initialized["result"]["agentCapabilities"]["loadSession"],
                false
            );
        }
        let session = client
            .rpc(
                "session/new",
                json!({"cwd":fixture.root.join("workspace"),"mcpServers":[]}),
            )
            .await;
        assert!(session.get("error").is_none());
        client.session = session["result"]["sessionId"].as_str().unwrap().into();
        client
    }
    async fn send(&mut self, value: Value) {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        self.input
            .as_mut()
            .unwrap()
            .write_all(&bytes)
            .await
            .unwrap();
        self.input.as_mut().unwrap().flush().await.unwrap();
    }
    async fn begin(&mut self, method: &str, params: Value) -> u64 {
        self.serial += 1;
        let id = self.serial;
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        id
    }
    async fn next(&mut self) -> Value {
        let frame = tokio::time::timeout(WAIT, self.frames.recv())
            .await
            .unwrap()
            .expect("ACP ended before expected response");
        self.seen.push(frame.clone());
        frame
    }
    async fn response(&mut self, id: u64) -> Value {
        if let Some(index) = self.saved.iter().position(|frame| frame["id"] == id) {
            return self.saved.remove(index).unwrap();
        }
        loop {
            let frame = self.next().await;
            if frame.get("method").is_none() && frame["id"] == id {
                assert_ne!(frame.get("result").is_some(), frame.get("error").is_some());
                return frame;
            }
            if frame["method"] == "elicitation/create" {
                self.forms.push(frame);
            } else if frame.get("method").is_none() {
                self.saved.push_back(frame);
            } else {
                assert!(frame.get("id").is_none(), "unexpected ACP request");
            }
        }
    }
    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.begin(method, params).await;
        self.response(id).await
    }
    async fn prompt(&mut self, request: Value) -> Value {
        let session = self.session.clone();
        self.rpc(
            "session/prompt",
            json!({"sessionId":session,
            "prompt":[{"type":"text","text":serde_json::to_string(&request).unwrap()}]}),
        )
        .await
    }
    fn start(&self, key: &str, input: Value) -> Value {
        json!({"v":1,"action":"start","workflow":self.workflow,"revision":self.revision,
            "input":input,"idempotencyKey":key})
    }
    async fn operation(&mut self, operation: &str) -> Value {
        let session = self.session.clone();
        self.rpc(
            "_acpflow/operation",
            json!({"v":1,"sessionId":session,"operationId":operation}),
        )
        .await
    }
    async fn form(&mut self) -> Value {
        if let Some(frame) = self.forms.first() {
            return frame.clone();
        }
        loop {
            let frame = self.next().await;
            if frame["method"] == "elicitation/create" {
                self.forms.push(frame.clone());
                return frame;
            }
            if frame.get("method").is_none() {
                self.saved.push_back(frame);
            } else {
                assert!(frame.get("id").is_none());
            }
        }
    }
    async fn recorded_question(&mut self) {
        loop {
            let frame = self.next().await;
            if frame["method"] == "session/update" {
                let update = &frame["params"]["update"];
                if update["sessionUpdate"] == "agent_message_chunk"
                    && let Some(text) = update["content"]["text"].as_str()
                    && let Ok(notice) = serde_json::from_str::<Value>(text)
                    && notice["notice"] == "input_recorded"
                    && notice["kind"] == "question"
                {
                    return;
                }
            }
            if frame["method"] == "elicitation/create" {
                self.forms.push(frame);
            } else if frame.get("method").is_none() {
                self.saved.push_back(frame);
            } else {
                assert!(frame.get("id").is_none());
            }
        }
    }
    async fn finish(mut self) {
        self.input.take();
        let status = tokio::time::timeout(WAIT, self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success(), "ACP lifetime-close failed");
        tokio::time::timeout(Duration::from_secs(5), self.reader)
            .await
            .unwrap()
            .unwrap();
    }
}

fn output(view: &Value, expected: &str) {
    assert_eq!(view["operation"]["status"], "succeeded");
    assert_eq!(view["operation"]["controllerPhase"], "detached");
    assert_eq!(view["output"]["structured"], json!({"choice":expected}));
}

fn prompt_done(frame: &Value, status: &str) {
    assert!(frame.get("error").is_none());
    assert_eq!(frame["result"]["stopReason"], "end_turn");
    assert_eq!(
        frame["result"]["_meta"][META]["operation"]["status"],
        status
    );
}

fn canonical_progress(client: &Client, operation: &str, expected: &str) {
    let mut identities = BTreeSet::new();
    let mut previous = (0_u64, 0_u64);
    let mut started = 0;
    let mut finished = 0;
    let mut terminal = 0;
    for frame in &client.seen {
        if frame["method"] != "session/update" {
            continue;
        }
        let update = &frame["params"]["update"];
        let meta = &update["_meta"][META];
        if meta["operationId"] != operation || !meta["eventId"].is_string() {
            continue;
        }
        let seq: u64 = meta["seq"].as_str().unwrap().parse().unwrap();
        let ordinal = meta["ordinal"].as_u64().unwrap();
        assert!(
            (seq, ordinal) > previous,
            "canonical progress reordered/duplicated"
        );
        previous = (seq, ordinal);
        assert!(identities.insert((meta["eventId"].as_str().unwrap(), ordinal)));
        match update["sessionUpdate"].as_str().unwrap() {
            "tool_call" => {
                started += 1;
                assert!(update["toolCallId"].is_string());
            }
            "tool_call_update" => {
                finished += 1;
            }
            "agent_message_chunk" => {
                let body: Value =
                    serde_json::from_str(update["content"]["text"].as_str().unwrap()).unwrap();
                if body["status"] == "succeeded" {
                    assert_eq!(body["operationId"], operation);
                    assert_eq!(body["output"]["structured"], json!({"choice":expected}));
                    terminal += 1;
                }
            }
            _ => {}
        }
    }
    assert_eq!(started, 1);
    assert_eq!(finished, 1);
    assert_eq!(terminal, 1);
}

async fn question_pending(
    client: &mut Client,
    fixture: &Fixture,
    key: &str,
) -> (Value, String, String) {
    let request = client.start(key, json!({"permit":true}));
    let interim = client.prompt(request).await;
    prompt_done(&interim, "waiting_human");
    assert_eq!(interim["result"]["_meta"][META]["pending"], true);
    let form = client.form().await;
    assert_eq!(form["params"]["sessionId"], client.session);
    assert_eq!(form["params"]["mode"], "form");
    assert_eq!(
        form["params"]["requestedSchema"]["properties"]["choice"]["enum"],
        json!(["alpha", "beta"])
    );
    let (operation, flow) = fixture.only_operation();
    assert_eq!(form["params"]["_meta"][META]["operationId"], operation);
    assert_eq!(fixture.count("QuestionRequested"), 1);
    assert_eq!(fixture.count("prompt_dispatch"), 1);
    let snapshot = client.operation(&operation).await;
    assert!(snapshot.get("error").is_none());
    assert!(snapshot["result"]["output"].is_null());
    (form, operation, flow)
}

fn answer(form: &Value, generation_delta: u64) -> Value {
    let meta = &form["params"]["_meta"][META];
    json!({"v":1,"action":"answer_question","operationId":meta["operationId"],
        "controllerEpoch":meta["controllerEpoch"],"requestId":meta["requestId"],
        "generation":meta["generation"].as_u64().unwrap()+generation_delta,
        "outcome":"accept","data":{"choice":"alpha"}})
}

#[tokio::test]
async fn independent_acp_plain_final_progress_replay_and_refused_load() {
    let fixture = Fixture::new("no_replay").await;
    let mut client = Client::open(&fixture, true, true).await;
    let start = client.start("plain-final", json!({"permit":true}));
    let completed = client.prompt(start.clone()).await;
    prompt_done(&completed, "succeeded");
    assert_eq!(completed["result"]["_meta"][META]["pending"], false);
    let (operation, flow) = fixture.only_operation();
    fixture.completed(&operation, &flow);
    let inspected = client.operation(&operation).await;
    output(&inspected["result"], "none");
    canonical_progress(&client, &operation, "none");
    assert!(client.forms.is_empty());
    let store = Store::open_read_only(&fixture.db).unwrap();
    let usage = store.metering_view(&flow).unwrap().flow_totals;
    assert_eq!(usage.turns, 1);
    assert_eq!(usage.input_tokens.known_sum, 5);
    assert_eq!(usage.output_tokens.known_sum, 7);
    assert!(usage.input_tokens.complete && usage.output_tokens.complete);
    let events = fixture.events();
    let trace = fixture.trace();
    prompt_done(&client.prompt(start).await, "succeeded");
    assert_eq!(fixture.events(), events);
    assert_eq!(fixture.trace(), trace);
    canonical_progress(&client, &operation, "none");
    let sid = client.session.clone();
    let rejected = client
        .rpc(
            "session/load",
            json!({"sessionId":sid,
        "cwd":fixture.root.join("workspace"),"mcpServers":[]}),
        )
        .await;
    assert!(rejected.get("error").is_some());
    assert_eq!(fixture.events(), events);
    assert_eq!(fixture.trace(), trace);
    assert_eq!(
        fixture.scalar("SELECT COUNT(*) FROM integration_operations"),
        1
    );
    client.finish().await;
    fixture.completed(&operation, &flow);
}

#[tokio::test]
async fn independent_acp_plain_question_answer_requires_explicit_continue() {
    let fixture = Fixture::new("replay").await;
    let mut client = Client::open(&fixture, true, true).await;
    let (form, operation, flow) = question_pending(&mut client, &fixture, "question").await;
    let sid = client.session.clone();
    let before = fixture.events();
    let stale = client
        .rpc(
            "_acpflow/answer",
            json!({"sessionId":sid,"request":answer(&form,1)}),
        )
        .await;
    assert!(stale.get("error").is_some());
    assert_eq!(fixture.events(), before);
    let mut foreign = answer(&form, 0);
    foreign["operationId"] = json!("op_00000000000000000000000000000000");
    let denied = client
        .rpc(
            "_acpflow/answer",
            json!({"sessionId":sid,"request":foreign}),
        )
        .await;
    assert!(denied.get("error").is_some());
    assert_eq!(fixture.events(), before);
    // Only the real form response can create this first recorded notice.
    client.send(json!({"jsonrpc":"2.0","id":form["id"],"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
    client.recorded_question().await;
    let after_answer = fixture.events();
    let duplicate = client
        .rpc(
            "_acpflow/answer",
            json!({"sessionId":sid,"request":answer(&form,0)}),
        )
        .await;
    assert!(duplicate.get("error").is_none());
    assert_eq!(duplicate["result"]["continuationRequired"], true);
    assert_eq!(fixture.events(), after_answer);
    assert_eq!(fixture.count("QuestionAnswered"), 1);
    assert_eq!(fixture.count("QuestionConsumed"), 0);
    assert_eq!(fixture.count("prompt_dispatch"), 1);
    let continued = client
        .prompt(json!({"v":1,"action":"continue","operationId":operation,"controllerEpoch":1}))
        .await;
    prompt_done(&continued, "succeeded");
    fixture.completed(&operation, &flow);
    let view = client.operation(&operation).await;
    output(&view["result"], "alpha");
    let trace = fixture.trace();
    let questions = trace
        .iter()
        .filter(|row| row["kind"] == "question_sent")
        .collect::<Vec<_>>();
    assert_eq!(questions.len(), 2);
    assert_ne!(questions[0]["rpc"], questions[1]["rpc"]);
    assert_eq!(questions[0]["logical"], questions[1]["logical"]);
    assert_eq!(client.forms.len(), 1);
    assert_eq!(fixture.count("QuestionRequested"), 1);
    assert_eq!(fixture.count("QuestionAnswered"), 1);
    assert_eq!(fixture.count("QuestionConsumed"), 1);
    assert_eq!(fixture.count("prompt_dispatch"), 2);
    let usage = Store::open_read_only(&fixture.db)
        .unwrap()
        .metering_view(&flow)
        .unwrap()
        .flow_totals;
    assert_eq!(usage.turns, 2);
    assert_eq!(usage.input_tokens.known_sum, 7);
    assert_eq!(usage.output_tokens.known_sum, 10);
    assert!(usage.input_tokens.complete && usage.output_tokens.complete);
    canonical_progress(&client, &operation, "alpha");
    client.finish().await;
}

#[tokio::test]
async fn independent_acp_plain_capability_input_and_missing_host_prestart_refusal() {
    let fixture = Fixture::new("replay").await;
    let events = fixture.events();
    for (host, interactions, input) in [
        (true, false, json!({"permit":true})),
        (true, true, json!({"permit":"invalid"})),
        (false, true, json!({"permit":true})),
    ] {
        let mut client = Client::open(&fixture, host, interactions).await;
        let request = client.start("refused-before-start", input);
        let denied = client.prompt(request).await;
        assert!(denied.get("error").is_some());
        assert!(client.forms.is_empty());
        client.finish().await;
        assert_eq!(
            fixture.scalar("SELECT COUNT(*) FROM integration_operations"),
            0
        );
        assert!(
            Store::open_read_only(&fixture.db)
                .unwrap()
                .flows()
                .unwrap()
                .is_empty()
        );
        assert_eq!(fixture.events(), events);
        assert!(fixture.trace().is_empty());
    }
}

#[tokio::test]
async fn independent_acp_plain_explicit_cancel_and_eof_have_distinct_business_results() {
    for cancel in [true, false] {
        let fixture = Fixture::new("replay").await;
        let mut client = Client::open(&fixture, true, true).await;
        let (form, operation, flow) = question_pending(&mut client, &fixture, "interrupted").await;
        if cancel {
            let sid = client.session.clone();
            client
                .send(json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":sid}}))
                .await;
            let observed = client.operation(&operation).await;
            assert!(observed.get("error").is_none());
            assert_eq!(observed["result"]["operation"]["status"], "cancelled");
            // A late form cannot undo the authenticated cancellation or dispatch.
            client.send(json!({"jsonrpc":"2.0","id":form["id"],"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
            let barrier = client.operation(&operation).await;
            assert_eq!(barrier["result"]["operation"]["status"], "cancelled");
        }
        client.finish().await;
        fixture.completed(&operation, &flow);
        let expected = if cancel {
            acpflow::state::FlowStatus::Cancelled
        } else {
            acpflow::state::FlowStatus::WaitingHuman
        };
        assert_eq!(
            Store::open_read_only(&fixture.db)
                .unwrap()
                .flow(&flow)
                .unwrap()
                .status,
            expected
        );
        assert_eq!(fixture.count("CancelRequested"), usize::from(cancel));
        assert_eq!(fixture.count("QuestionAnswered"), 0);
        assert_eq!(fixture.count("QuestionConsumed"), 0);
        assert_eq!(fixture.count("prompt_dispatch"), 1);
        assert_eq!(
            fixture
                .trace()
                .iter()
                .filter(|row| row["kind"] == "prompt_started")
                .count(),
            1
        );
    }
}
