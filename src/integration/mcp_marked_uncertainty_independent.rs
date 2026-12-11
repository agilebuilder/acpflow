//! Independent real JSON-lines/duplex consumer; no production parser as Oracle.
#![cfg(all(windows, feature = "test-hooks"))]
use crate::{
    definition::LoadedDefinition,
    integration::{
        cleanup::{DetachCommitFault, authorized_detach, detach_commit_fault_for},
        facade::Integration,
        plain_host_file::PlainHostFile,
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

struct Fixture {
    root: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    host: PathBuf,
}
fn input(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed fixture input required"));
    assert!(path.is_absolute() && path.is_file());
    dunce::canonicalize(path).unwrap()
}
impl Fixture {
    fn new() -> Self {
        Self::with_template("Choose a synthetic public value.")
    }
    fn with_template(template: &str) -> Self {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-mcp-uncertainty-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _preserved = temp.keep();
        eprintln!("MCP_UNCERTAINTY_TASK_ROOT={}", root.display());
        let private = root.join("protected");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let helper = root.join("launcher.exe");
        std::fs::copy(input("M3_WIN_NORMAL_LAUNCHER"), &helper).unwrap();
        let peer = root.join("question-peer.py");
        std::fs::copy(input("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        let schema = root.join("output.schema.json");
        std::fs::write(
            &schema,
            serde_json::to_vec(&json!({"type":"object",
            "properties":{"action":{"type":"string"},"choice":{"type":"string"}},
            "required":["action","choice"],"additionalProperties":false}))
            .unwrap(),
        )
        .unwrap();
        let definition_path = root.join("flow.json");
        std::fs::write(&definition_path, serde_json::to_vec(&json!({"acpflow_version":"1",
            "flow":{"id":"uncertain_mcp","contract_version":"1","outputs":[
                {"name":"choice","from":"nodes.worker.output.structured.choice"}]},
            "runtimes":{"peer":{"command":input("M3_PLAIN_ACP_PYTHON"),
                "args":["-I","-B","-u",peer,"replay",root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer",
                "permission":"require_approval","input":{"template":template},
                "output_contract":{"structured":"json_final","schema_ref":"output.schema.json"},
                "limits":{"timeout":"30s"}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"end","from":"worker","to":"end"}]})).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&definition_path).unwrap();
        let db = root.join("engine.db");
        let mut setup = Integration::setup(Store::open(&db).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&db, &private.join("original.db")).unwrap();
        let host = private.join("host.json");
        PlainHostFile::create(&host, &db, "worker", &helper).unwrap();
        let policy = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,
            "nodes":{"worker":{"pick":{"non_secret":true,"schema":{"type":"object",
                "properties":{"choice":{"type":"string","enum":["alpha","beta"]}},
                "required":["choice"]}}}}}))
            .unwrap(),
        )
        .unwrap();
        let profile = private.join("profile.json");
        LaunchProfile::provision_plain_interactive(
            &profile,
            &db,
            &[Registration {
                id: "uncertain_mcp",
                definition: &definition,
                workspace: &root,
            }],
            &policy,
            &host,
        )
        .unwrap();
        Self {
            root,
            db,
            profile,
            host,
        }
    }
    fn store(&self) -> Store {
        Store::open_read_only(&self.db).unwrap()
    }
    fn flow(&self, operation: &str) -> String {
        self.store()
            .connection
            .query_row(
                "SELECT flow_id FROM integration_operations WHERE operation_id=?1",
                [operation],
                |row| row.get(0),
            )
            .unwrap()
    }
    fn events(&self, flow: &str) -> Vec<String> {
        self.store()
            .events(Some(flow))
            .unwrap()
            .iter()
            .map(crate::event::encode)
            .collect::<crate::Result<Vec<_>>>()
            .unwrap()
    }
    fn trace(&self) -> Vec<Value> {
        let text = match std::fs::read_to_string(self.root.join("trace.jsonl")) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(_) => panic!("fixture trace unavailable"),
        };
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn lock_busy(&self, operation: &str) {
        let store = self.store();
        assert!(matches!(
            Store::maintenance_lock(store.database_path(), operation),
            Err(crate::Error::Busy)
        ));
    }
    fn closed_detached(&self, operation: &str) {
        let store = self.store();
        let flow = self.flow(operation);
        store.verify_chain().unwrap();
        let launches = store.agent_launches(&flow).unwrap();
        assert!(!launches.is_empty());
        assert!(
            launches
                .iter()
                .all(|launch| launch.closed && launch.purpose.is_some() && !launch.revoked)
        );
        assert_eq!(
            crate::integration::controller_history::read(&store.connection, operation)
                .unwrap()
                .phase,
            crate::integration::facade::ControllerPhase::Detached
        );
        drop(Store::maintenance_lock(store.database_path(), operation).unwrap());
        drop(Store::maintenance_lock(store.database_path(), &flow).unwrap());
    }
}
struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    server: tokio::task::JoinHandle<crate::Result<()>>,
    tool: String,
}
impl Client {
    async fn open(f: &Fixture) -> Self {
        let (client, server) = tokio::io::duplex(65536);
        let (input, output) = tokio::io::split(server);
        let profile = f.profile.clone();
        let host = f.host.clone();
        let task = tokio::spawn(async move {
            super::run_with_plain_host(&profile, &host, input, output).await
        });
        let (reader, writer) = tokio::io::split(client);
        let mut c = Self {
            reader: BufReader::new(reader),
            writer,
            server: task,
            tool: String::new(),
        };
        c.send(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},
            "clientInfo":{"name":"independent-uncertainty","version":"1"}}}),
        )
        .await;
        assert!(c.response(1).await["result"].is_object());
        c.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        c.send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .await;
        let list = c.response(2).await;
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        c.tool = tools[0]["name"].as_str().unwrap().to_owned();
        c
    }
    async fn send(&mut self, value: Value) {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        self.writer.write_all(&bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }
    async fn next(&mut self) -> Value {
        let mut line = String::new();
        let count = tokio::time::timeout(Duration::from_secs(45), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(count > 0 && line.len() <= 1024 * 1024);
        serde_json::from_str(&line).unwrap()
    }
    async fn response(&mut self, id: i64) -> Value {
        let frame = self.next().await;
        assert_eq!(frame["id"], id);
        assert!(frame.get("method").is_none());
        frame
    }
    async fn call(&mut self, id: i64) {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":self.tool,"arguments":{"input":{},"idempotencyKey":"same-key"}}}))
            .await;
    }
    async fn question(&mut self) -> (Value, String) {
        let form = self.next().await;
        assert_eq!(form["method"], "elicitation/create");
        let message: Value =
            serde_json::from_str(form["params"]["message"].as_str().unwrap()).unwrap();
        let operation = message["operationId"].as_str().unwrap().to_owned();
        assert!(operation.starts_with("op_"));
        (form["id"].clone(), operation)
    }
    async fn answer(&mut self, form: Value) {
        self.send(json!({"jsonrpc":"2.0","id":form,"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
    }
    async fn close(mut self) {
        self.writer.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(45), self.server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
fn pending(frame: &Value, operation: &str) {
    assert_eq!(frame["result"]["isError"], true);
    let value: Value =
        serde_json::from_str(frame["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(value["code"], "operation_pending");
    assert_eq!(value["operationId"], operation);
    assert!(frame["result"].get("structuredContent").is_none());
}
async fn final_replay(f: &Fixture, operation: &str, flow: &str) {
    let before = f.events(flow);
    let trace = f.trace();
    let mut client = Client::open(f).await;
    client.call(3).await;
    let result = client.response(3).await;
    assert_eq!(result["result"]["structuredContent"]["status"], "succeeded");
    assert_eq!(
        result["result"]["structuredContent"]["operationId"],
        operation
    );
    assert_eq!(
        result["result"]["structuredContent"]["outputs"],
        json!({"choice":"alpha"})
    );
    client.close().await;
    assert_eq!(f.events(flow), before);
    assert_eq!(f.trace(), trace);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_mcp_uncertain_q_terminal_replay_is_read_only_until_eof() {
    let f = Fixture::new();
    let mut client = Client::open(&f).await;
    client.call(3).await;
    let (form, operation) = client.question().await;
    authorized_detach::quiescing_fault_for(
        &operation,
        authorized_detach::QuiescingFault::BlockConfirmation,
    );
    client.answer(form).await;
    pending(&client.response(3).await, &operation);
    let flow = f.flow(&operation);
    assert_eq!(f.store().flow(&flow).unwrap().status, FlowStatus::Succeeded);
    f.lock_busy(&operation);
    let before = f.events(&flow);
    let trace = f.trace();
    client.call(4).await;
    pending(&client.response(4).await, &operation);
    assert_eq!(f.events(&flow), before);
    assert_eq!(f.trace(), trace);
    client.close().await;
    f.closed_detached(&operation);
    final_replay(&f, &operation, &flow).await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_mcp_uncertain_cancel_keeps_waiting_business_and_native_custody() {
    let f = Fixture::new();
    let mut client = Client::open(&f).await;
    client.call(3).await;
    let (_, operation) = client.question().await;
    let flow = f.flow(&operation);
    assert_eq!(
        f.store().flow(&flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert!(
        f.store()
            .agent_launches(&flow)
            .unwrap()
            .iter()
            .any(|launch| !launch.closed)
    );
    authorized_detach::quiescing_fault_for(
        &operation,
        authorized_detach::QuiescingFault::BlockConfirmation,
    );
    client
        .send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}))
        .await;
    client
        .send(json!({"jsonrpc":"2.0","id":9,"method":"ping"}))
        .await;
    assert_eq!(client.response(9).await["result"], json!({}));
    f.lock_busy(&operation);
    assert_ne!(
        crate::integration::controller_history::read(&f.store().connection, &operation)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert_eq!(
        f.store().flow(&flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert!(
        f.store()
            .events(Some(&flow))
            .unwrap()
            .iter()
            .all(|event| event.kind != "FlowCancelled")
    );
    client.close().await;
    f.closed_detached(&operation);
    assert_eq!(
        f.store().flow(&flow).unwrap().status,
        FlowStatus::WaitingHuman
    );
    assert!(
        f.store()
            .events(Some(&flow))
            .unwrap()
            .iter()
            .all(|event| event.kind != "FlowCancelled")
    );
    newer_active_is_not_old_detached(&f, &operation, &flow).await;
}

async fn newer_active_is_not_old_detached(f: &Fixture, operation: &str, flow: &str) {
    let profile = LaunchProfile::open(&f.profile).unwrap();
    let (api, caller) = profile.connect().unwrap();
    let request = crate::integration::request::Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"attach",
            "operationId":operation,"controllerEpoch":1}))
        .unwrap(),
    )
    .unwrap();
    let pending_acquire =
        crate::integration::cleanup::acquisition::begin(&api.store, &caller, &request).unwrap();
    let (authority, _) =
        crate::integration::cleanup::acquisition::confirm(&pending_acquire, &caller).unwrap();
    assert_eq!(authority.epoch, 2);
    // Genuine acquisition; drop the returned real authority, never steal its
    // lock or install/drive an Engine. Latest Active2 is not historical D1.
    drop(authority);
    drop(pending_acquire);
    let store = f.store();
    let current =
        crate::integration::controller_history::read(&store.connection, operation).unwrap();
    assert_eq!(current.epoch, 2);
    assert_eq!(
        current.phase,
        crate::integration::facade::ControllerPhase::Active
    );
    drop(Store::maintenance_lock(store.database_path(), operation).unwrap());
    drop(store);
    let before = f.events(flow);
    let trace = f.trace();
    let mut observer = Client::open(f).await;
    observer.call(3).await;
    pending(&observer.response(3).await, operation);
    observer.close().await;
    assert_eq!(f.events(flow), before);
    assert_eq!(f.trace(), trace);
}

#[tokio::test(flavor = "current_thread")]
async fn independent_mcp_uncertain_d_bytes_cannot_publish_before_owner_confirmation() {
    let f = Fixture::new();
    let mut client = Client::open(&f).await;
    client.call(3).await;
    let (form, operation) = client.question().await;
    detach_commit_fault_for(&operation, DetachCommitFault::BlockConfirmation);
    client.answer(form).await;
    pending(&client.response(3).await, &operation);
    let flow = f.flow(&operation);
    assert_eq!(f.store().flow(&flow).unwrap().status, FlowStatus::Succeeded);
    assert_eq!(
        crate::integration::controller_history::read(&f.store().connection, &operation)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    f.lock_busy(&operation);
    let before = f.events(&flow);
    let trace = f.trace();
    client.call(4).await;
    pending(&client.response(4).await, &operation);
    assert_eq!(f.events(&flow), before);
    assert_eq!(f.trace(), trace);
    client.close().await;
    f.closed_detached(&operation);
    final_replay(&f, &operation, &flow).await;
}

fn error_payload(frame: &Value) -> Value {
    assert_eq!(frame["result"]["isError"], true);
    serde_json::from_str(frame["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn independent_mcp_observer_real_prelaunch_and_started_without_ready_failures() {
    for started in [false, true] {
        let f = if started {
            Fixture::new()
        } else {
            Fixture::with_template("{{flow.input.absent}}")
        };
        let mut client = Client::open(&f).await;
        if started {
            crate::agent_process::journal::lose_next_commit_observation();
        }
        client.call(3).await;
        if started {
            let initial = client.response(3).await;
            let result = error_payload(&initial);
            let operation = result["operationId"].as_str().unwrap().to_owned();
            pending(&initial, &operation);
            let flow = f.flow(&operation);
            assert_ready_none_pending(&f, &operation, &flow);
            let before = ready_none_snapshot(&f, &flow);
            client.call(4).await;
            pending(&client.response(4).await, &operation);
            assert_eq!(ready_none_snapshot(&f, &flow), before);
            assert_ready_none_pending(&f, &operation, &flow);
            client.close().await;
            let mut observer = Client::open(&f).await;
            observer.call(3).await;
            pending(&observer.response(3).await, &operation);
            observer.close().await;
            assert_eq!(ready_none_snapshot(&f, &flow), before);
            assert_ready_none_pending(&f, &operation, &flow);
            continue;
        }
        let result = error_payload(&client.response(3).await);
        assert_eq!(result["code"], "operation_failed");
        let operation = result["operationId"].as_str().unwrap().to_owned();
        let flow = f.flow(&operation);
        assert_eq!(f.store().flow(&flow).unwrap().status, FlowStatus::Failed);
        let launches = f.store().agent_launches(&flow).unwrap();
        assert!(launches.is_empty());
        assert!(
            f.store()
                .events(Some(&flow))
                .unwrap()
                .iter()
                .all(|event| event.kind != "AgentLaunchStarted")
        );
        assert_eq!(
            crate::integration::controller_history::read(&f.store().connection, &operation)
                .unwrap()
                .phase,
            crate::integration::facade::ControllerPhase::Detached
        );
        assert!(f.trace().is_empty(), "no ACP Runtime in either failed path");
        let before = f.events(&flow);
        client.call(4).await;
        let replay = error_payload(&client.response(4).await);
        assert_eq!(replay["code"], "operation_failed");
        assert_eq!(replay["operationId"], operation);
        assert_eq!(f.events(&flow), before);
        assert!(f.trace().is_empty());
        client.close().await;
    }
}

fn assert_ready_none_pending(f: &Fixture, operation: &str, flow: &str) {
    let store = f.store();
    store.verify_chain().unwrap();
    assert!(!store.flow(flow).unwrap().status.terminal());
    let node = store
        .node(&crate::store::node_instance_id(flow, "worker"))
        .unwrap();
    assert_eq!(node.status, crate::state::NodeStatus::Running);
    let launches = store.agent_launches(flow).unwrap();
    assert_eq!(launches.len(), 1);
    let launch = &launches[0];
    assert!(launch.closed && launch.ready.is_none() && !launch.authorized && !launch.revoked);
    let purpose = launch.purpose.as_ref().expect("real marked birth required");
    purpose.validate().unwrap();
    assert_eq!(purpose.operation_id, operation);
    assert_eq!(purpose.root_flow_id, flow);
    assert_eq!(purpose.birth_flow_id, flow);
    assert_eq!(purpose.physical_node_id, node.id);
    assert_eq!(purpose.attempt, node.attempt);
    assert_eq!(purpose.controller_epoch, 1);
    assert_eq!(launch.birth_node_id, node.id);
    assert_eq!(launch.birth_attempt, node.attempt);
    let request =
        crate::integration::plain_history::request(&store.connection, purpose, &launch.nonce)
            .unwrap();
    assert_eq!(request.origin, *purpose);
    assert_eq!(request.request_hash, launch.request_hash);
    assert_eq!(
        request.protocol,
        crate::agent_process::plain_protocol::WINDOWS_PROTOCOL
    );
    let events = store.events(Some(flow)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "AgentLaunchStarted")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "AgentLaunchClosed")
            .count(),
        1
    );
    let birth = events
        .iter()
        .find(|event| event.event_id == format!("agent:{}:AgentLaunchStarted", launch.nonce))
        .unwrap();
    let closed = events
        .iter()
        .find(|event| event.event_id == format!("agent:{}:AgentLaunchClosed", launch.nonce))
        .unwrap();
    assert!(birth.seq < closed.seq);
    assert_eq!(closed.node_instance_id.as_deref(), Some(node.id.as_str()));
    assert_eq!(closed.payload["agent_control"]["nonce"], launch.nonce);
    assert!(closed.payload["agent_control"]["ready_hash"].is_null());
    assert!(matches!(
        closed.payload["agent_control"]["callbacks"].as_str(),
        Some("scope" | "parent_exited")
    ));
    assert!(events.iter().all(|event| !matches!(
        event.kind.as_str(),
        "AgentLaunchOwned"
            | "AgentLaunchAuthorized"
            | "AgentLaunchRevoked"
            | "SessionReady"
            | "prompt_dispatch"
    )));
    let metering = store.metering_view(flow).unwrap();
    assert!(metering.turns.is_empty());
    assert_eq!(metering.flow_totals.turns, 0);
    assert_eq!(metering.flow_totals.input_tokens.known_sum, 0);
    assert_eq!(metering.flow_totals.output_tokens.known_sum, 0);
    assert!(f.trace().is_empty());
    f.closed_detached(operation);
}

fn ready_none_snapshot(f: &Fixture, flow: &str) -> String {
    let store = f.store();
    store
        .consistent_read(|store| {
            // Hash only fixed fixture state; a failed equality never logs Runtime
            // configuration or credential material. Reads confer no native proof.
            let bytes = serde_json::to_vec(&json!({
                "events": store.events(Some(flow))?,
                "flow": store.flow(flow)?,
                "nodes": store.nodes(flow)?,
                "launches": store.agent_launches(flow)?,
                "metering": store.metering_view(flow)?,
            }))
            .map_err(|_| crate::Error::Corrupt)?;
            Ok(crate::event::digest(&bytes))
        })
        .unwrap()
}

fn copy_observer(
    f: &Fixture,
    label: &str,
) -> (Integration, crate::integration::facade::Caller, PathBuf) {
    let directory = f.root.join(label);
    std::fs::create_dir(&directory).unwrap();
    let database = directory.join("engine.db");
    // All original server writers have joined. Preserve any SQLite siblings;
    // require the unmodified copy to pass before deliberately corrupting it.
    std::fs::copy(&f.db, &database).unwrap();
    for suffix in ["-wal", "-shm"] {
        let original = PathBuf::from(format!("{}{suffix}", f.db.display()));
        if original.exists() {
            std::fs::copy(
                original,
                PathBuf::from(format!("{}{suffix}", database.display())),
            )
            .unwrap();
        }
    }
    let bytes = zeroize::Zeroizing::new(
        crate::vault::private_file::PrivateFile::new(&f.profile)
            .unwrap()
            .read()
            .unwrap(),
    );
    let profile: Value = serde_json::from_slice(&bytes).unwrap();
    let token = profile["token"].as_str().unwrap();
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    for (index, byte) in secret.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&token[index * 2..index * 2 + 2], 16).unwrap();
    }
    let credential = crate::integration::facade::Credential::from_bytes(*secret);
    let mut api = Integration::open(&database).unwrap();
    let caller = api
        .authenticate(profile["principal"].as_str().unwrap(), &credential)
        .unwrap();
    (api, caller, database)
}

#[tokio::test(flavor = "current_thread")]
async fn independent_mcp_observer_rejects_missing_and_corrupt_close_copies() {
    let f = Fixture::new();
    let mut client = Client::open(&f).await;
    client.call(3).await;
    let (form, operation) = client.question().await;
    client.answer(form).await;
    assert_eq!(
        client.response(3).await["result"]["structuredContent"]["status"],
        "succeeded"
    );
    client.close().await;
    f.closed_detached(&operation);
    let flow = f.flow(&operation);
    let original_events = f.events(&flow);
    let original_trace = f.trace();
    let closed_count = f.store().agent_launches(&flow).unwrap().len();
    assert!(closed_count > 0);
    let original_files = sqlite_file_hashes(&f.db);
    for missing in [true, false] {
        let (api, caller, copy) = copy_observer(
            &f,
            if missing {
                "missing-close"
            } else {
                "corrupt-close"
            },
        );
        assert!(
            crate::integration::mcp::terminal_result(&api, &caller, &operation)
                .unwrap()
                .is_some()
        );
        let connection = rusqlite::Connection::open(&copy).unwrap();
        // This owned negative copy must permit deletion of a referenced event
        // so the refusal Oracle can run. Production connections and the real
        // original remain untouched; restore FK enforcement before observing.
        connection.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let triggers = {
            let mut statement=connection.prepare("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND tbl_name='event_log' ORDER BY name").unwrap();
            statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap()
        };
        // NEGATIVE COPY ONLY: remove immutable-write guards solely to damage
        // history, then restore their exact original definitions. Never use
        // this path to manufacture accepted Authority/admission/Closed/D.
        for (name, _) in &triggers {
            connection
                .execute_batch(&format!("DROP TRIGGER \"{}\"", name.replace('"', "\"\"")))
                .unwrap();
        }
        let affected = if missing {
            connection
                .execute(
                    "DELETE FROM event_log WHERE flow_instance_id=?1 AND kind='AgentLaunchClosed'",
                    [&flow],
                )
                .unwrap()
        } else {
            connection.execute("UPDATE event_log SET payload='{}' WHERE flow_instance_id=?1 AND kind='AgentLaunchClosed'",[&flow]).unwrap()
        };
        assert_eq!(affected, closed_count);
        for (_, sql) in &triggers {
            connection.execute_batch(sql).unwrap();
        }
        connection.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        assert_eq!(
            connection
                .query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        drop(connection);
        let changes = api.store.connection.total_changes();
        assert!(matches!(
            crate::integration::mcp::terminal_result(&api, &caller, &operation),
            Err(_) | Ok(None)
        ));
        assert_eq!(api.store.connection.total_changes(), changes);
    }
    // Earlier authenticated chain rejection is sufficient refusal; this does
    // not claim to isolate a particular observer branch or mint native proof.
    assert_eq!(sqlite_file_hashes(&f.db), original_files);
    assert_eq!(f.events(&flow), original_events);
    assert_eq!(f.trace(), original_trace);
}

fn sqlite_file_hashes(database: &std::path::Path) -> Vec<(String, String)> {
    ["", "-wal", "-shm"]
        .into_iter()
        .filter_map(|suffix| {
            let path = PathBuf::from(format!("{}{suffix}", database.display()));
            if path.exists() {
                Some((
                    suffix.to_owned(),
                    crate::event::digest(&std::fs::read(path).unwrap()),
                ))
            } else {
                None
            }
        })
        .collect()
}
