#![cfg(all(windows, feature = "integration"))]
//! Independent actual-CLI/raw-JSON MCP qualification, never a production parser
//! or exporter Oracle. New candidate: no execution result is claimed here.
//! Five cases only. Q/D uncertainty needs library IO plus existing hooks; a
//! production CLI has no wire fault flag. The fifth case uses a real Approval
//! and Gate to bypass the declared Agent, never a fabricated launch/Closed/D.
//!
//! Separate library-only uncertainty plan (not implemented by wire tricks here):
//! run the real paired carrier on library IO under the existing current-thread
//! operation-scoped Q/D BlockConfirmation hooks. Obtain operation identity from
//! its genuine pending form; preserve real Start and original receipt custody.
//! A committed business terminal with unresolved Q/D must return only pending;
//! read/replay must not confirm it. A later explicit lifetime close may confirm
//! the original obligation; a new-session same-key read then returns the sealed
//! result without new prompt/launch/answer/usage. Retain old red and exact events,
//! original operation lock and no-force native proof. Private hooks require a
//! library unit-test author; production CLI exposes no such fault constructor.

use acpflow::{
    integration::{profile::LaunchProfile, upgrade},
    store::Store,
};
use serde_json::{Value, json};
use std::{ffi::OsString, path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::mpsc,
    task::JoinHandle,
};

const WAIT: Duration = Duration::from_secs(45);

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
            .prefix("acpflow-public-marked-mcp-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(directory.path()).unwrap();
        let _retained = directory.keep();
        eprintln!("MARKED_MCP_TASK_ROOT={}", root.display());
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
          "flow":{"id":"public_marked_independent","contract_version":"1","outputs":[{"name":"choice","from":"nodes.worker.output.structured.choice"}]},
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
}
impl Client {
    async fn open(fixture: &Fixture, host: bool, forms: bool, label: &str) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-mcp"));
        command.arg("--profile").arg(&fixture.profile);
        if host {
            command.arg("--plain-agent-host").arg(&fixture.host);
        }
        let stderr =
            std::fs::File::create(fixture.root.join(format!("{label}-stderr.log"))).unwrap();
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .kill_on_drop(true);
        // No breakaway/new Job/whole-machine inventory. The reviewed outer
        // owning-Job runner contains every child naturally inherited here.
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (send, frames) = mpsc::channel(16);
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                assert!(line.len() <= 1024 * 1024, "oversized MCP frame");
                let frame: Value =
                    serde_json::from_str(&line).expect("server emitted non-JSON stdout");
                if send.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let mut client = Self {
            child,
            input,
            frames,
            reader,
        };
        let capabilities = if forms {
            json!({"elicitation":{"form":{}}})
        } else {
            json!({})
        };
        let initialized=client.rpc(1,"initialize",json!({"protocolVersion":"2025-11-25","capabilities":capabilities,"clientInfo":{"name":"independent-raw-client","version":"1"}})).await;
        assert_eq!(initialized["result"]["protocolVersion"], "2025-11-25");
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        client
    }
    async fn send(&mut self, frame: Value) {
        let mut bytes = serde_json::to_vec(&frame).unwrap();
        bytes.push(b'\n');
        self.input
            .as_mut()
            .unwrap()
            .write_all(&bytes)
            .await
            .unwrap();
        self.input.as_mut().unwrap().flush().await.unwrap();
    }
    async fn next(&mut self) -> Value {
        tokio::time::timeout(WAIT, self.frames.recv())
            .await
            .unwrap()
            .expect("MCP stream ended before expected frame")
    }
    async fn rpc(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        let response = self.next().await;
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], id);
        response
    }
    async fn tool(&mut self) -> String {
        let response = self.rpc(2, "tools/list", json!({})).await;
        let tools = response["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["execution"]["taskSupport"], "forbidden");
        tools[0]["name"].as_str().unwrap().into()
    }
    async fn call(&mut self, id: u64, tool: &str, key: &str, input: Value) {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":{"input":input,"idempotencyKey":key}}})).await;
    }
    async fn finish(mut self) {
        self.input.take();
        let status = tokio::time::timeout(WAIT, self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success(), "MCP lifetime-close failed");
        tokio::time::timeout(Duration::from_secs(5), self.reader)
            .await
            .unwrap()
            .unwrap();
    }
}

fn success(frame: &Value, id: u64, choice: &str) -> (String, String) {
    assert_eq!(frame["id"], id);
    assert!(frame.get("error").is_none());
    assert_ne!(frame["result"]["isError"], true);
    let result = &frame["result"]["structuredContent"];
    assert_eq!(result["status"], "succeeded");
    assert_eq!(result["outputs"], json!({"choice":choice}));
    (
        result["operationId"].as_str().unwrap().into(),
        result["flowId"].as_str().unwrap().into(),
    )
}
fn actual_form(frame: &Value) -> Value {
    assert_eq!(frame["method"], "elicitation/create");
    assert_eq!(frame["params"]["mode"], "form");
    assert_eq!(
        frame["params"]["requestedSchema"]["properties"]["choice"]["enum"],
        json!(["alpha", "beta"])
    );
    frame["id"].clone()
}

#[tokio::test]
async fn independent_cli_marked_forms_replay_and_no_redispatch() {
    let fixture = Fixture::new("replay").await;
    let mut client = Client::open(&fixture, true, true, "first").await;
    let tool = client.tool().await;
    client
        .call(3, &tool, "stable-key", json!({"permit":true}))
        .await;
    let form = actual_form(&client.next().await);
    client.send(json!({"jsonrpc":"2.0","id":form,"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
    let result = client.next().await;
    let (operation, flow) = success(&result, 3, "alpha");
    fixture.completed(&operation, &flow);
    let trace = fixture.trace();
    let questions = trace
        .iter()
        .filter(|row| row["kind"] == "question_sent")
        .collect::<Vec<_>>();
    assert_eq!(questions.len(), 2);
    assert_ne!(questions[0]["rpc"], questions[1]["rpc"]);
    assert_eq!(questions[0]["logical"], questions[1]["logical"]);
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
    let events = fixture.events();
    client.finish().await;
    let sessions = fixture.scalar("SELECT COUNT(*) FROM integration_sessions");
    let mut replay = Client::open(&fixture, true, true, "replay").await;
    assert_eq!(replay.tool().await, tool);
    assert_eq!(
        fixture.scalar("SELECT COUNT(*) FROM integration_sessions"),
        sessions + 1
    );
    replay
        .call(4, &tool, "stable-key", json!({"permit":true}))
        .await;
    let observed = replay.next().await;
    assert_eq!(
        success(&observed, 4, "alpha"),
        (operation.clone(), flow.clone())
    );
    replay
        .call(5, &tool, "stable-key", json!({"permit":false}))
        .await;
    let changed = replay.next().await;
    assert_eq!(changed["id"], 5);
    assert!(changed.get("error").is_some());
    assert_eq!(fixture.events(), events);
    assert_eq!(fixture.trace(), trace);
    assert_eq!(
        fixture.scalar("SELECT COUNT(*) FROM integration_operations"),
        1
    );
    replay.finish().await;
    fixture.completed(&operation, &flow);
}

#[tokio::test]
async fn independent_cli_marked_noforms_and_nohost_refuse_before_start() {
    let fixture = Fixture::new("replay").await;
    let mut known = Client::open(&fixture, true, true, "discover").await;
    let tool = known.tool().await;
    known.finish().await;
    let events = fixture.events();
    for (host, forms, label) in [(true, false, "noforms"), (false, true, "nohost")] {
        let mut client = Client::open(&fixture, host, forms, label).await;
        let listed = client.rpc(2, "tools/list", json!({})).await;
        assert!(listed["result"]["tools"].as_array().unwrap().is_empty());
        client
            .call(3, &tool, "refused-key", json!({"permit":true}))
            .await;
        let rejected = client.next().await;
        assert_eq!(rejected["id"], 3);
        assert!(rejected.get("error").is_some());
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
async fn independent_cli_marked_no_runtime_replay_keeps_ordinary_output() {
    let fixture = Fixture::new("no_replay").await;
    let mut client = Client::open(&fixture, true, true, "no-replay").await;
    let tool = client.tool().await;
    client.call(3, &tool, "no-replay-key", json!({})).await;
    let result = client.next().await;
    let (operation, flow) = success(&result, 3, "none");
    assert_eq!(fixture.count("QuestionRequested"), 0);
    assert_eq!(fixture.count("QuestionAnswered"), 0);
    assert_eq!(fixture.count("QuestionConsumed"), 0);
    assert_eq!(fixture.count("prompt_dispatch"), 1);
    assert!(
        fixture
            .trace()
            .iter()
            .any(|row| row["kind"] == "question_refused")
    );
    fixture.completed(&operation, &flow);
    client.finish().await;
}

#[tokio::test]
async fn independent_cli_marked_cancel_late_form_and_eof_preserve_business() {
    for cancel in [true, false] {
        let fixture = Fixture::new("replay").await;
        let mut client = Client::open(&fixture, true, true, "lifetime").await;
        let tool = client.tool().await;
        client.call(3, &tool, "interrupted-key", json!({})).await;
        let form = actual_form(&client.next().await);
        let (operation, flow) = fixture.only_operation();
        if cancel {
            client.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}})).await;
            client.send(json!({"jsonrpc":"2.0","id":form,"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
            // Ordered protocol barrier: no response for cancelled call3 and no
            // new form may appear before this ordinary tools/list response.
            let barrier = client.rpc(4, "tools/list", json!({})).await;
            assert!(barrier["result"]["tools"].is_array());
        }
        client.finish().await;
        fixture.completed(&operation, &flow);
        assert_eq!(
            Store::open_read_only(&fixture.db)
                .unwrap()
                .flow(&flow)
                .unwrap()
                .status,
            acpflow::state::FlowStatus::WaitingHuman
        );
        assert_eq!(fixture.count("QuestionAnswered"), 0);
        assert_eq!(fixture.count("QuestionConsumed"), 0);
        assert_eq!(fixture.count("prompt_dispatch"), 1);
        assert_eq!(fixture.count("FlowCancelled"), 0);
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

#[tokio::test]
async fn independent_cli_marked_real_approval_gate_zero_launch_and_replay() {
    let fixture = Fixture::new_shape("replay", true).await;
    let mut client = Client::open(&fixture, true, true, "bypass").await;
    let tool = client.tool().await;
    client.call(3, &tool, "gate-key", json!({})).await;
    let form = client.next().await;
    assert_eq!(form["method"], "elicitation/create");
    assert_eq!(form["params"]["mode"], "form");
    assert_eq!(
        form["params"]["requestedSchema"]["properties"]["decision"]["enum"],
        json!(["approve", "reject"])
    );
    client.send(json!({"jsonrpc":"2.0","id":form["id"],"result":{"action":"accept","content":{"decision":"reject"}}})).await;
    let response = client.next().await;
    assert_eq!(response["id"], 3);
    assert!(response.get("error").is_none());
    assert_ne!(response["result"]["isError"], true);
    let result = &response["result"]["structuredContent"];
    assert_eq!(result["status"], "succeeded");
    assert_eq!(result["outputs"], json!({"approved":false}));
    let operation = result["operationId"].as_str().unwrap().to_owned();
    let flow = result["flowId"].as_str().unwrap().to_owned();
    let store = Store::open_read_only(&fixture.db).unwrap();
    store.verify_chain().unwrap();
    assert!(store.agent_launches(&flow).unwrap().is_empty());
    assert!(fixture.trace().is_empty());
    assert_eq!(fixture.count("prompt_dispatch"), 0);
    assert_eq!(fixture.count("QuestionRequested"), 0);
    let events = store.events(Some(&flow)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "IntegrationDriverDetached")
            .count(),
        1
    );
    assert!(!events.iter().any(|event| event.kind == "NodeStart"
        && event.node_instance_id.as_deref() == Some(format!("{flow}:worker").as_str())));
    let phase: String = fixture
        .reader()
        .query_row(
            "SELECT phase FROM integration_controllers WHERE operation_id=?1",
            [&operation],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(phase, "detached");
    let history = fixture.events();
    client.finish().await;
    let mut replay = Client::open(&fixture, true, true, "bypass-replay").await;
    assert_eq!(replay.tool().await, tool);
    replay.call(4, &tool, "gate-key", json!({})).await;
    let observed = replay.next().await;
    assert_eq!(observed["id"], 4);
    assert_eq!(observed["result"], response["result"]);
    replay.finish().await;
    assert_eq!(fixture.events(), history);
    assert!(fixture.trace().is_empty());
    assert_eq!(
        fixture.scalar("SELECT COUNT(*) FROM integration_operations"),
        1
    );
}
