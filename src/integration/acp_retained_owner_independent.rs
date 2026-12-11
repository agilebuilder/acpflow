//! Independent v0.15 ACP retained-owner tests. Fixture/client preparation only
//! until the concrete gated projection and Session interfaces are finalized.
#![cfg(all(windows, feature = "test-hooks"))]
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{
        plain_host_file::PlainHostFile, profile::Registration, question::QuestionPolicy,
    },
    store::Store,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

struct Fixture {
    root: std::path::PathBuf,
    db: std::path::PathBuf,
    profile: std::path::PathBuf,
    host: std::path::PathBuf,
    catalog: Vec<crate::integration::profile::CatalogEntry>,
}
fn pinned_input(name: &str) -> std::path::PathBuf {
    let path =
        std::path::PathBuf::from(std::env::var_os(name).expect("reviewed fixture input required"));
    assert!(path.is_absolute() && path.is_file());
    dunce::canonicalize(path).unwrap()
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-acp-retained-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _preserved = temp.keep();
        eprintln!("ACP_RETAINED_TASK_ROOT={}", root.display());
        let private = root.join("protected");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let helper = root.join("launcher.exe");
        std::fs::copy(pinned_input("M3_WIN_NORMAL_LAUNCHER"), &helper).unwrap();
        let peer = root.join("question-peer.py");
        std::fs::copy(pinned_input("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        std::fs::write(
            root.join("output.schema.json"),
            serde_json::to_vec(&json!({"type":"object",
            "properties":{"action":{"type":"string"},"choice":{"type":"string"}},
            "required":["action","choice"],"additionalProperties":false}))
            .unwrap(),
        )
        .unwrap();
        let path = root.join("flow.json");
        std::fs::write(&path,serde_json::to_vec(&json!({"acpflow_version":"1",
            "flow":{"id":"acp_retained","contract_version":"1","outputs":[
                {"name":"choice","from":"nodes.worker.output.structured.choice"}]},
            "runtimes":{"peer":{"command":pinned_input("M3_PLAIN_ACP_PYTHON"),
                "args":["-I","-B","-u",peer,"replay",root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer",
                "permission":"require_approval","input":{"template":"Choose a synthetic public value."},
                "output_contract":{"structured":"json_final","schema_ref":"output.schema.json"},
                "limits":{"timeout":"30s"}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"end","from":"worker","to":"end"}]})).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let db = root.join("engine.db");
        let mut setup = Integration::setup(Store::open(&db).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&db, &private.join("original.db")).unwrap();
        let host = private.join("host.json");
        PlainHostFile::create(&host, &db, "worker", &helper).unwrap();
        let questions = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,"nodes":{
            "worker":{"pick":{"non_secret":true,"schema":{"type":"object","properties":{
                "choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]}}}}}))
            .unwrap(),
        )
        .unwrap();
        let profile = private.join("profile.json");
        let catalog = LaunchProfile::provision_plain_interactive(
            &profile,
            &db,
            &[Registration {
                id: "acp_retained",
                definition: &definition,
                workspace: &root,
            }],
            &questions,
            &host,
        )
        .unwrap();
        Self {
            root,
            db,
            profile,
            host,
            catalog,
        }
    }
    fn invocation(&self, key: &str) -> Value {
        json!({"v":1,"action":"start","workflow":self.catalog[0].workflow,
            "revision":self.catalog[0].revision,"input":{},"idempotencyKey":key})
    }
    fn store(&self) -> Store {
        Store::open_read_only(&self.db).unwrap()
    }
    fn trace(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.join("trace.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    server: JoinHandle<crate::Result<Disconnect>>,
    frames: Vec<Value>,
    adapter: Arc<Adapter>,
    session: Arc<Session>,
}
impl Client {
    async fn open(f: &Fixture) -> Self {
        Self::with_retention(f, super::super::conversation::RetentionPolicy::default()).await
    }
    async fn with_retention(
        f: &Fixture,
        retention: super::super::conversation::RetentionPolicy,
    ) -> Self {
        let (profile, host) = LaunchProfile::open_with_plain_host(&f.profile, &f.host).unwrap();
        let (api, caller) = profile.connect_with_plain_host(&host).unwrap();
        let conversation = api
            .new_conversation_with_retention(&caller, retention)
            .unwrap();
        let session = Session::new(api, caller, conversation, true);
        let (channel, sink, wire) = Wire::with_questions();
        let adapter = Arc::new(Adapter {
            profile: Arc::new(profile),
            plain_code_host: None,
            plain_host: Some(Arc::new(host)),
            ready: AtomicBool::new(true),
            approval: AtomicBool::new(true),
            permission: AtomicBool::new(true),
            question: AtomicBool::new(true),
            host_slots: Arc::new(tokio::sync::Semaphore::new(32)),
            sessions: Mutex::new(BTreeMap::from([(
                session.conversation.id().to_owned(),
                session.clone(),
            )])),
            sink,
            open: Mutex::new(true),
        });
        // Trusted fixture has already authenticated this Session/capability.
        // This carrier routes through ACTUAL product handlers; it does not test
        // whole-entry initialization/CLI negotiation (external tests do that).
        let prompt = adapter.clone();
        let extension = adapter.clone();
        let sdk = tokio::spawn(async move {
            Agent
                .v1()
                .on_receive_request(
                    async move |request: PromptRequest, responder, cx| {
                        let prompt = prompt.clone();
                        let connection = cx.clone();
                        cx.spawn(async move {
                            responder.respond_with_result(turn(prompt, request, connection).await)
                        })?;
                        Ok(())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_request(
                    async move |request: ClientRequest, responder, _cx| {
                        let ClientRequest::ExtMethodRequest(request) = request else {
                            return Err(error(-32601));
                        };
                        let value = if request.method.as_ref() == "_acpflow/events" {
                            read_events(&extension, request).await?
                        } else {
                            extension_request(&extension, request)?
                        };
                        responder.respond(value)
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .connect_to(channel)
                .await
        });
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let (input, output) = tokio::io::split(server);
        let owned = adapter.clone();
        let cancel = adapter.clone();
        let task = tokio::spawn(async move {
            let reason = wire
                .run(input, output, move |notice| cancel.cancel(notice))
                .await;
            owned.quarantine();
            let owners = owned
                .sessions
                .lock()
                .unwrap()
                .values()
                .flat_map(|session| super::super::marked_owner::incurred(&session.caller))
                .collect::<Vec<_>>();
            for task in owned.abort_drivers() {
                let _ = task.await;
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(30),
                futures_util::future::join_all(owners.iter().map(|owner| owner.close_once())),
            )
            .await;
            sdk.abort();
            let _ = sdk.await;
            Ok(reason)
        });
        let (reader, writer) = tokio::io::split(client);
        if retention.max_items() == 1024 {
            start_publisher(&session, adapter.sink.clone()).unwrap();
        }
        Self {
            reader: BufReader::new(reader),
            writer,
            server: task,
            frames: Vec::new(),
            adapter,
            session,
        }
    }
    async fn send(&mut self, frame: Value) {
        let mut bytes = serde_json::to_vec(&frame).unwrap();
        bytes.push(b'\n');
        self.writer.write_all(&bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }
    async fn next(&mut self) -> Value {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(45), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(read > 0 && line.len() <= 1024 * 1024);
        let value: Value = serde_json::from_str(&line).unwrap();
        self.frames.push(value.clone());
        value
    }
    async fn response(&mut self, id: i64) -> Value {
        loop {
            let frame = self.next().await;
            if frame["id"] == id && frame.get("method").is_none() {
                return frame;
            }
        }
    }
    async fn prompt(&mut self, id: i64, session: &str, descriptor: Value) {
        self.send(
            json!({"jsonrpc":"2.0","id":id,"method":"session/prompt","params":{
            "sessionId":session,"prompt":[{"type":"text","text":descriptor.to_string()}]}}),
        )
        .await;
    }
    async fn operation(&mut self, id: i64, session: &str, operation: &str) -> Value {
        self.send(
            json!({"jsonrpc":"2.0","id":id,"method":"_acpflow/operation",
            "params":{"v":1,"sessionId":session,"operationId":operation}}),
        )
        .await;
        self.response(id).await
    }
    async fn close(mut self) {
        self.writer.shutdown().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(45), self.server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(result, Disconnect::Eof);
    }
}

fn source_metadata(frame: &Value) -> Option<&Value> {
    frame.pointer("/params/update/_meta/acpflow~1integration")
}
fn exposes_output(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            (matches!(key.as_str(), "output" | "outputs") && !value.is_null())
                || exposes_output(value)
        }),
        Value::Array(values) => values.iter().any(exposes_output),
        Value::String(text) => serde_json::from_str::<Value>(text)
            .ok()
            .is_some_and(|parsed| !parsed.is_string() && exposes_output(&parsed)),
        _ => false,
    }
}
fn flow(f: &Fixture, operation: &str) -> String {
    f.store()
        .connection
        .query_row(
            "SELECT flow_id FROM integration_operations WHERE operation_id=?1",
            [operation],
            |row| row.get(0),
        )
        .unwrap()
}
fn terminal(f: &Fixture, operation: &str) -> crate::event::Event {
    let id = flow(f, operation);
    assert_eq!(
        f.store().flow(&id).unwrap().status,
        crate::state::FlowStatus::Succeeded
    );
    let events = f
        .store()
        .events(Some(&id))
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == "FlowOutputsEvaluated")
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 1);
    events.into_iter().next().unwrap()
}
fn owner(session: &Session) -> Arc<crate::integration::marked_owner::Owner> {
    let owners = session.slot.lock().unwrap().native_owners.clone();
    assert_eq!(owners.len(), 1);
    owners[0].clone()
}
fn assert_withheld(session: &Session, operation: &str, barrier: i64) {
    let load = bundle(session).unwrap();
    assert!(!load.history.complete);
    assert!(load.history.source_watermark.parse::<i64>().unwrap() < barrier);
    assert!(
        load.history
            .operation_watermarks
            .get(operation)
            .unwrap()
            .parse::<i64>()
            .unwrap()
            < barrier
    );
    assert!(
        load.history
            .items
            .iter()
            .all(|item| item.seq.parse::<i64>().unwrap() < barrier)
    );
    assert!(
        load.history
            .excluded_through
            .values()
            .all(|seq| seq.parse::<i64>().unwrap() < barrier)
    );
    assert!(!exposes_output(&load.view));
    assert!(!exposes_output(&snapshot(session, operation).unwrap()));
}

#[tokio::test(flavor = "current_thread")]
async fn independent_acp_retained_q_barrier_all_views_and_original_item_delivery() {
    let f = Fixture::new();
    let mut client = Client::open(&f).await;
    let form = client.pending_question(&f).await;
    let operation = form["params"]["_meta"][META]["operationId"]
        .as_str()
        .unwrap()
        .to_owned();
    crate::integration::cleanup::authorized_detach::quiescing_fault_for(
        &operation,
        crate::integration::cleanup::authorized_detach::QuiescingFault::BlockConfirmation,
    );
    client.answer_continue(&form).await;
    let source = terminal(&f, &operation);
    let retained = owner(&client.session);
    assert!(!retained.released());
    assert_withheld(&client.session, &operation, source.seq);
    assert!(client.frames.iter().all(|frame| !exposes_output(frame)));
    assert!(
        client
            .frames
            .iter()
            .filter_map(source_metadata)
            .all(|meta| meta["seq"].as_str().unwrap().parse::<i64>().unwrap() < source.seq)
    );
    let sid = client.session.conversation.id().to_owned();
    assert!(!exposes_output(
        &client.operation(20, &sid, &operation).await
    ));
    let page = client.page(21, &operation, None).await;
    assert!(!exposes_output(&page));
    assert!(
        page["result"]["cursor"]
            .as_str()
            .unwrap()
            .rsplit('_')
            .next()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            < source.seq
    );
    assert_eq!(page["result"]["caughtUp"], false);
    let ahead =
        crate::integration::replay::cursor(&client.session.caller, &operation, source.seq).unwrap();
    assert_eq!(
        client.page(22, &operation, Some(ahead)).await["error"]["code"],
        -32019
    );
    assert!(*client.session.delivery.lock().await < source.seq);
    // The last actual request/response barrier has consumed earlier wire writes.
    // Recheck the complete pre-confirmation observation interval, including
    // canonical frames received while reading operation/events responses.
    assert!(client.frames.iter().all(|frame| !exposes_output(frame)));
    assert!(
        client
            .frames
            .iter()
            .filter_map(source_metadata)
            .all(|meta| meta["seq"].as_str().unwrap().parse::<i64>().unwrap() < source.seq)
    );
    let trace = f.trace();
    retained.confirm_cleanup().await.unwrap();
    retained.wait().await.unwrap();
    assert!(retained.released());
    client.session.changed.notify_one();
    loop {
        let frame = client.next().await;
        if source_metadata(&frame).is_some_and(|meta| meta["eventId"] == source.event_id) {
            break;
        }
    }
    let load = bundle(&client.session).unwrap();
    let items = load
        .history
        .items
        .iter()
        .filter(|item| item.event_id == source.event_id)
        .collect::<Vec<_>>();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].seq, source.seq.to_string());
    assert_eq!(items[0].ordinal, 0);
    assert!(exposes_output(
        &client.operation(23, &sid, &operation).await
    ));
    let session = client.session.clone();
    let sink = client.adapter.sink.clone();
    let delivery = tokio::spawn(async move { deliver(&session, &sink, true).await });
    delivery.await.unwrap().unwrap();
    // Join establishes completed writes; a later actual response establishes
    // that the independent reader has consumed those writes before counting.
    let _ = client.operation(24, &sid, &operation).await;
    assert_eq!(
        client
            .frames
            .iter()
            .filter_map(source_metadata)
            .filter(|meta| meta["eventId"] == source.event_id)
            .count(),
        1
    );
    assert_eq!(f.trace(), trace);
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_acp_retained_d_bytes_cannot_replace_group_or_admit_new_key() {
    let f = Fixture::new();
    let mut client = Client::open(&f).await;
    let form = client.pending_question(&f).await;
    let operation = form["params"]["_meta"][META]["operationId"]
        .as_str()
        .unwrap()
        .to_owned();
    crate::integration::cleanup::detach_commit_fault_for(
        &operation,
        crate::integration::cleanup::DetachCommitFault::BlockConfirmation,
    );
    client.answer_continue(&form).await;
    let retained = owner(&client.session);
    assert!(!retained.released());
    let store = f.store();
    assert_eq!(
        crate::integration::controller_history::read(&store.connection, &operation)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert!(matches!(
        Store::maintenance_lock(store.database_path(), &operation),
        Err(crate::Error::Busy)
    ));
    let count: i64 = store
        .connection
        .query_row("SELECT count(*) FROM integration_operations", [], |row| {
            row.get(0)
        })
        .unwrap();
    let before = store
        .events(None)
        .unwrap()
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<Vec<_>>>()
        .unwrap();
    drop(store);
    let sid = client.session.conversation.id().to_owned();
    client.prompt(20, &sid, f.invocation("new-key")).await;
    assert_eq!(client.response(20).await["error"]["code"], -32010);
    assert!(Arc::ptr_eq(&owner(&client.session), &retained));
    let current: i64 = f
        .store()
        .connection
        .query_row("SELECT count(*) FROM integration_operations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(current, count);
    assert_eq!(
        f.store()
            .events(None)
            .unwrap()
            .iter()
            .map(crate::event::encode)
            .collect::<crate::Result<Vec<_>>>()
            .unwrap(),
        before
    );
    // Fresh genuine Caller/Session has no local Owner list; global old custody
    // must still hide output and report pending instead of trusting D bytes.
    let (api, caller) = client
        .adapter
        .profile
        .connect_with_plain_host(client.adapter.plain_host.as_ref().unwrap())
        .unwrap();
    let context = api.new_conversation(&caller).unwrap();
    let fresh = Session::new(api, caller, context, true);
    client
        .adapter
        .sessions
        .lock()
        .unwrap()
        .insert(fresh.conversation.id().to_owned(), fresh.clone());
    client
        .prompt(21, fresh.conversation.id(), f.invocation("original"))
        .await;
    let replay = client.response(21).await;
    assert_eq!(replay["result"]["_meta"][META]["pending"], true);
    assert!(!exposes_output(&replay));
    assert!(fresh.slot.lock().unwrap().native_owners.is_empty());
    assert!(!retained.released());
    assert!(Arc::ptr_eq(&owner(&client.session), &retained));
    // A second genuine group remains alive at EOF; shutdown must visit both.
    client
        .prompt(
            22,
            fresh.conversation.id(),
            f.invocation("other-session-work"),
        )
        .await;
    let _ = client.response(22).await;
    let other = owner(&fresh);
    assert!(!other.released());
    assert!(!Arc::ptr_eq(&other, &retained));
    let prompts = f
        .trace()
        .iter()
        .filter(|row| row["kind"] == "prompt_started")
        .count();
    client.close().await;
    assert!(retained.released());
    assert!(other.released());
    assert_eq!(
        f.trace()
            .iter()
            .filter(|row| row["kind"] == "prompt_started")
            .count(),
        prompts
    );
    // Existing genuine Storage counterexample, not a fabricated D projection.
    let mut observer = Client::open(&f).await;
    crate::agent_process::journal::lose_next_commit_observation();
    let sid = observer.session.conversation.id().to_owned();
    let trace = f.trace();
    observer
        .prompt(30, &sid, f.invocation("storage-without-ready"))
        .await;
    assert!(!exposes_output(&observer.response(30).await));
    let original = owner(&observer.session);
    assert!(original.released());
    let op = original.control().authority.operation.clone();
    let operation_flow = flow(&f, &op);
    let store = f.store();
    assert!(!store.flow(&operation_flow).unwrap().status.terminal());
    let launches = store.agent_launches(&operation_flow).unwrap();
    assert_eq!(launches.len(), 1);
    assert!(
        launches[0].closed
            && launches[0].ready.is_none()
            && !launches[0].authorized
            && !launches[0].revoked
    );
    assert_eq!(
        crate::integration::controller_history::read(&store.connection, &op)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    drop(Store::maintenance_lock(store.database_path(), &op).unwrap());
    assert!(observed_snapshot(&observer.session, &op).unwrap().1);
    assert!(crate::integration::marked_owner::incurred(&observer.session.caller).is_empty());
    assert!(!exposes_output(&observer.operation(31, &sid, &op).await));
    assert_eq!(f.trace(), trace);
    observer.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_acp_retained_expired_handler_snapshot_respects_same_terminal_barrier() {
    let f = Fixture::new();
    let retention =
        crate::integration::conversation::RetentionPolicy::new(2, 8 * 1024 * 1024).unwrap();
    let mut client = Client::with_retention(&f, retention).await;
    let request =
        Request::parse(&serde_json::to_vec(&f.invocation("retained-low-window")).unwrap()).unwrap();
    let receipt = {
        let mut api = client.session.api.lock().unwrap();
        api.start_in_conversation(
            &client.session.caller,
            &client.session.conversation,
            &request,
        )
        .unwrap()
    };
    let operation = receipt.view.operation_id;
    let controller = receipt.controller.unwrap();
    let actual = crate::integration::marked_owner::Owner::register(
        controller,
        client.session.caller.clone(),
    )
    .unwrap();
    {
        let mut slot = client.session.slot.lock().unwrap();
        slot.operation = Some(operation.clone());
        slot.control = Some(actual.control());
        slot.native_owners.push(actual.clone());
    }
    // Real retained native producer; no MCP form loop/row/proof substitute.
    // This group targets the actual read_events + Wire handler, not ACP actor
    // construction. The first two groups execute actual ACP turn/LiveActor.
    let caller = client.session.caller.clone();
    let op = operation.clone();
    let (pending_tx, pending_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    actual
        .start_producer(
            Arc::new(|_| Ok(())),
            None,
            move |mut live, _path| async move {
                let initial = live.drive_initial().await?;
                assert_eq!(initial.status, crate::state::FlowStatus::WaitingHuman);
                pending_tx.send(()).map_err(|_| crate::Error::Busy)?;
                resume_rx.await.map_err(|_| crate::Error::Busy)?;
                let request = Request::parse(
                    &serde_json::to_vec(&json!({"v":1,"action":"continue",
            "operationId":op,"controllerEpoch":1}))
                    .unwrap(),
                )
                .unwrap();
                let outcome = live.continue_operation(&caller, &request).await?;
                assert_eq!(outcome.status, crate::state::FlowStatus::Succeeded);
                Ok(outcome.output.ok_or(crate::Error::Corrupt)?.structured)
            },
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(45), pending_rx)
        .await
        .unwrap()
        .unwrap();
    let question = {
        let api = client.session.api.lock().unwrap();
        api.questions(&client.session.caller, &operation)
            .unwrap()
            .remove(0)
    };
    let answer = Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"answer_question",
        "operationId":operation,"controllerEpoch":1,"requestId":question.request_id,
        "generation":question.generation,"outcome":"accept","data":{"choice":"alpha"}}))
        .unwrap(),
    )
    .unwrap();
    actual
        .control()
        .answer_question(&client.session.caller, &answer)
        .unwrap();
    crate::integration::cleanup::authorized_detach::quiescing_fault_for(
        &operation,
        crate::integration::cleanup::authorized_detach::QuiescingFault::BlockConfirmation,
    );
    resume_tx.send(()).unwrap();
    assert!(actual.wait().await.is_err());
    let source = terminal(&f, &operation);
    assert!(!actual.released());
    assert_withheld(&client.session, &operation, source.seq);
    let history = bundle(&client.session).unwrap();
    assert!(
        history
            .history
            .excluded_through
            .get(&operation)
            .unwrap()
            .parse::<i64>()
            .unwrap()
            > 0
    );
    let before = f
        .store()
        .events(None)
        .unwrap()
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        client.page(30, &operation, None).await["error"]["code"],
        -32020
    );
    let expired = client
        .frames
        .iter()
        .rev()
        .find_map(|frame| {
            let view = frame.pointer("/params/_meta/acpflow~1integration")?;
            (view["kind"] == "cursor_expired").then_some(view)
        })
        .expect("actual expired-cursor replacement frame");
    assert!(!exposes_output(expired));
    assert!(
        expired["restart"]
            .as_str()
            .unwrap()
            .rsplit('_')
            .next()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            < source.seq
    );
    assert_eq!(
        f.store()
            .events(None)
            .unwrap()
            .iter()
            .map(crate::event::encode)
            .collect::<crate::Result<Vec<_>>>()
            .unwrap(),
        before
    );
    actual.confirm_cleanup().await.unwrap();
    actual.wait().await.unwrap();
    assert!(actual.released());
    let load = bundle(&client.session).unwrap();
    let items = load
        .history
        .items
        .iter()
        .filter(|item| item.event_id == source.event_id)
        .collect::<Vec<_>>();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].seq, source.seq.to_string());
    assert_eq!(items[0].ordinal, 0);
    client.close().await;
}
impl Client {
    async fn pending_question(&mut self, f: &Fixture) -> Value {
        let sid = self.session.conversation.id().to_owned();
        self.prompt(10, &sid, f.invocation("original")).await;
        let _ = self.response(10).await;
        loop {
            if let Some(form) = self
                .frames
                .iter()
                .find(|frame| frame["method"] == "elicitation/create")
            {
                return form.clone();
            }
            self.next().await;
        }
    }
    async fn answer_continue(&mut self, form: &Value) {
        let meta = &form["params"]["_meta"][META];
        let sid = self.session.conversation.id().to_owned();
        self.send(json!({"jsonrpc":"2.0","id":11,"method":"_acpflow/answer","params":{
            "sessionId":sid,"request":{"v":1,"action":"answer_question","operationId":meta["operationId"],
            "controllerEpoch":meta["controllerEpoch"],"requestId":meta["requestId"],"generation":meta["generation"],
            "outcome":"accept","data":{"choice":"alpha"}}}})).await;
        assert!(self.response(11).await.get("result").is_some());
        self.send(json!({"jsonrpc":"2.0","id":form["id"],"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
        self.prompt(
            12,
            &sid,
            json!({"v":1,"action":"continue","operationId":meta["operationId"],
            "controllerEpoch":meta["controllerEpoch"]}),
        )
        .await;
        let _ = self.response(12).await;
    }
    async fn page(&mut self, id: i64, operation: &str, after: Option<String>) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"_acpflow/events","params":{
            "v":1,"sessionId":self.session.conversation.id(),"operationId":operation,"after":after,"limit":128}})).await;
        self.response(id).await
    }
}

// Whole old profile-only entry. This helper does not construct an Adapter,
// Session, Caller, snapshot or release decision; all requests go over real Wire.
struct LegacyWholeClient {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    task: JoinHandle<Disconnect>,
    frames: Vec<Value>,
    sid: String,
}
impl LegacyWholeClient {
    async fn open(f: &Fixture) -> Self {
        let profile = LaunchProfile::open(&f.profile).unwrap();
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let (input, output) = tokio::io::split(server);
        let task = tokio::spawn(super::serve(profile, input, output));
        let (reader, writer) = tokio::io::split(client);
        let mut c = Self {
            reader: BufReader::new(reader),
            writer,
            task,
            frames: Vec::new(),
            sid: String::new(),
        };
        let initialized = c.rpc(101, "initialize", json!({"protocolVersion":1,
            "clientCapabilities":{"elicitation":{"form":{}}},
            "_meta":{META:{"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"interactions":true}}})).await;
        assert!(initialized.get("error").is_none());
        assert_eq!(
            initialized["result"]["agentCapabilities"]["loadSession"],
            true
        );
        let session = c
            .rpc(102, "session/new", json!({"cwd":f.root,"mcpServers":[]}))
            .await;
        assert!(session.get("error").is_none());
        c.sid = session["result"]["sessionId"].as_str().unwrap().to_owned();
        c
    }
    async fn send(&mut self, frame: Value) {
        let mut bytes = serde_json::to_vec(&frame).unwrap();
        bytes.push(b'\n');
        self.writer.write_all(&bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }
    async fn next(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(45), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0 && line.len() <= 1024 * 1024);
        let frame: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(frame["jsonrpc"], "2.0");
        self.frames.push(frame.clone());
        frame
    }
    async fn rpc(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        loop {
            let frame = self.next().await;
            if frame.get("method").is_none() && frame["id"] == id {
                return frame;
            }
        }
    }
    async fn prompt(&mut self, id: i64, request: Value) -> Value {
        self.rpc(
            id,
            "session/prompt",
            json!({"sessionId":self.sid,"prompt":[{"type":"text","text":request.to_string()}]}),
        )
        .await
    }
    async fn operation(&mut self, id: i64, op: &str) -> Value {
        self.rpc(
            id,
            "_acpflow/operation",
            json!({"v":1,"sessionId":self.sid,"operationId":op}),
        )
        .await
    }
    async fn close(mut self) {
        self.writer.shutdown().await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(45), self.task)
                .await
                .unwrap()
                .unwrap(),
            Disconnect::Eof
        );
    }
}
#[tokio::test(flavor = "current_thread")]
async fn independent_acp_legacy_entry_withholds_other_session_marked_terminal_until_real_release() {
    let f = Fixture::new();
    let mut native = Client::open(&f).await;
    let form = native.pending_question(&f).await;
    let op = form["params"]["_meta"][META]["operationId"]
        .as_str()
        .unwrap()
        .to_owned();
    crate::integration::cleanup::detach_commit_fault_for(
        &op,
        crate::integration::cleanup::DetachCommitFault::BlockConfirmation,
    );
    native.answer_continue(&form).await;
    let retained = owner(&native.session);
    let terminal = terminal(&f, &op);
    assert!(!retained.released());
    let s = f.store();
    assert_eq!(
        crate::integration::controller_history::read(&s.connection, &op)
            .unwrap()
            .phase,
        crate::integration::facade::ControllerPhase::Detached
    );
    assert!(matches!(
        Store::maintenance_lock(s.database_path(), &op),
        Err(crate::Error::Busy)
    ));
    drop(s);
    let events = serde_json::to_value(f.store().events(None).unwrap()).unwrap();
    let trace = f.trace();
    // A real new whole-serving connection authenticates another Caller without
    // host capability. Same-key replay must still inspect the target custody.
    let mut legacy = LegacyWholeClient::open(&f).await;
    let replay = legacy.prompt(110, f.invocation("original")).await;
    assert!(replay.get("error").is_none());
    assert_eq!(
        replay["result"]["_meta"][META]["pending"], true,
        "marked terminal leaked through profile-only same-key replay"
    );
    assert!(!exposes_output(&replay));
    let view = legacy.operation(111, &op).await;
    assert!(view.get("error").is_none());
    assert!(!exposes_output(&view));
    let page = legacy
        .rpc(
            112,
            "_acpflow/events",
            json!({"v":1,"sessionId":legacy.sid,
        "operationId":op,"after":null,"limit":128}),
        )
        .await;
    assert!(page.get("error").is_none());
    assert!(!exposes_output(&page));
    assert_eq!(page["result"]["caughtUp"], false);
    assert!(
        page["result"]["cursor"]
            .as_str()
            .unwrap()
            .rsplit('_')
            .next()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            < terminal.seq
    );
    // Whole read-only load preserves its existing complete-history requirement:
    // while terminal publication is withheld it must refuse before flushing it.
    let old_sid = native.session.conversation.id().to_owned();
    let loaded = legacy
        .rpc(
            113,
            "session/load",
            json!({"sessionId":old_sid,
        "cwd":f.root,"mcpServers":[]}),
        )
        .await;
    assert_eq!(loaded["error"]["code"], -32018);
    let _barrier = legacy.operation(114, &op).await;
    assert!(legacy.frames.iter().all(|frame| !exposes_output(frame)));
    assert!(
        legacy
            .frames
            .iter()
            .filter_map(source_metadata)
            .all(|meta| meta["seq"].as_str().unwrap().parse::<i64>().unwrap() < terminal.seq)
    );
    assert!(!retained.released());
    assert_eq!(
        serde_json::to_value(f.store().events(None).unwrap()).unwrap(),
        events
    );
    assert_eq!(f.trace(), trace);
    // Only the actual original Owner may resolve its original receipt.
    retained.confirm_cleanup().await.unwrap();
    retained.wait().await.unwrap();
    assert!(retained.released());
    let after = serde_json::to_value(f.store().events(None).unwrap()).unwrap();
    let view = legacy.operation(115, &op).await;
    assert!(exposes_output(&view));
    assert_eq!(
        view["result"]["output"]["structured"],
        json!({"choice":"alpha"})
    );
    let loaded = legacy
        .rpc(
            116,
            "session/load",
            json!({"sessionId":old_sid,
        "cwd":f.root,"mcpServers":[]}),
        )
        .await;
    assert!(loaded.get("error").is_none());
    let _barrier = legacy.operation(117, &op).await;
    let terminal_frames = legacy
        .frames
        .iter()
        .filter_map(source_metadata)
        .filter(|meta| meta["eventId"] == terminal.event_id)
        .collect::<Vec<_>>();
    assert_eq!(terminal_frames.len(), 1);
    assert_eq!(terminal_frames[0]["seq"], terminal.seq.to_string());
    assert_eq!(terminal_frames[0]["ordinal"], 0);
    assert_eq!(
        serde_json::to_value(f.store().events(None).unwrap()).unwrap(),
        after
    );
    assert_eq!(f.trace(), trace);
    legacy.close().await;
    native.close().await;
}
