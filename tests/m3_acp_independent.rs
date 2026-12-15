#![cfg(all(feature = "integration", feature = "test-hooks"))]
//! Independent raw-wire tests derived from integration v0.11.0, not adapter tests.
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        profile::{LaunchProfile, Registration},
    },
    store::Store,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

struct Fixture {
    _temp: tempfile::TempDir,
    work: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    revision: String,
}
impl Fixture {
    fn new(kind: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let base = dunce::canonicalize(temp.path()).unwrap();
        let work = base.join("workspace");
        std::fs::create_dir(&work).unwrap();
        let private = base.join("owner");
        LaunchProfile::create_directory(&private).unwrap();
        let db = base.join("operation.db");
        let profile = private.join("capability.json");
        let mut flow = json!({"id":"independent-wire","contract_version":"1","input_schema":{"type":"object","properties":{"n":{"type":"integer"}},"required":["n"],"additionalProperties":false}});
        let (nodes, edges) = if kind == "large" {
            flow["outputs"] = json!([{"name":"first","from":"nodes.produce.output.structured.chunk"},{"name":"second","from":"nodes.produce.output.structured.chunk"},{"name":"third","from":"nodes.produce.output.structured.chunk"},{"name":"fourth","from":"nodes.produce.output.structured.chunk"}]);
            (
                json!([{"id":"produce","type":"code","input":{"source":"flow.input"},"code":"return {chunk: 'x'.repeat(350000)};","limits":{"timeout_ms":5000}}]),
                json!([{"id":"enter","from":"start","to":"produce"},{"id":"leave","from":"produce","to":"end"}]),
            )
        } else if kind == "permission" {
            (
                json!([{"id":"peer","type":"agent","runtime":"probe","input":{"template":format!("write:{}",work.join("must-not-write.txt").display())},"output_contract":{"structured":"none"}}]),
                json!([{"id":"enter","from":"start","to":"peer"},{"id":"leave","from":"peer","to":"end"}]),
            )
        } else {
            flow["outputs"] =
                json!([{"name":"tripled","from":"nodes.calculate.output.structured.value"}]);
            (
                json!([{"id":"peer","type":"agent","runtime":"probe","input":{"template":if kind == "wait" {"wait"}else{"independent normal prompt"}},"output_contract":{"structured":"none"}},{"id":"calculate","type":"code","input":{"source":"flow.input"},"code":if kind == "failed" {"throw new Error('untrusted_failure_text');"}else{"return {value: input.n * 3};"},"limits":{"timeout_ms":5000}}]),
                json!([{"id":"enter","from":"start","to":"peer"},{"id":"advance","from":"peer","to":"calculate"},{"id":"leave","from":"calculate","to":"end"}]),
            )
        };
        let definition = json!({"acpflow_version":"1","flow":flow,"runtimes":{"probe":{"command":env!("CARGO_BIN_EXE_acp-test-agent")}},"nodes":nodes,"edges":edges});
        let document = base.join("definition.json");
        std::fs::write(&document, serde_json::to_vec(&definition).unwrap()).unwrap();
        let loaded = LoadedDefinition::load(&document).unwrap();
        let catalog = LaunchProfile::provision(
            &profile,
            &db,
            &[Registration {
                id: "independent",
                definition: &loaded,
                workspace: &work,
            }],
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .unwrap();
        Self {
            _temp: temp,
            work,
            db,
            profile,
            revision: catalog[0].revision.clone(),
        }
    }
    fn descriptor(&self, key: &str, n: i64) -> Value {
        json!({"v":1,"action":"start","workflow":"independent","revision":self.revision,"input":{"n":n},"idempotencyKey":key})
    }
    fn events(&self) -> Vec<acpflow::event::Event> {
        Store::open_read_only(&self.db)
            .unwrap()
            .events(None)
            .unwrap()
    }
    async fn prompt_active(&self) {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if std::fs::read_to_string(self.work.join("order"))
                    .unwrap_or_default()
                    .contains("start:wait")
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("actual peer did not reach its deterministic wait marker");
    }
}
struct WireClient {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
impl WireClient {
    fn start(f: &Fixture) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_acpflow-acp"))
            .args(["serve", "--profile"])
            .arg(&f.profile)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }
    async fn send(&mut self, id: Option<u64>, method: &str, params: Value) {
        let mut value = json!({"jsonrpc":"2.0","method":method,"params":params});
        if let Some(id) = id {
            value["id"] = json!(id);
        }
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        self.input
            .as_mut()
            .unwrap()
            .write_all(&bytes)
            .await
            .unwrap();
    }
    async fn reply(&mut self, id: u64) -> (Value, Vec<Value>) {
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let mut updates = vec![];
            loop {
                let mut line = String::new();
                assert!(
                    self.output.read_line(&mut line).await.unwrap() > 0,
                    "stdout closed before response {id}"
                );
                let value: Value = serde_json::from_str(&line).unwrap();
                if value["id"] == id {
                    return (value, updates);
                }
                updates.push(value);
            }
        })
        .await;
        let stage = match id {
            10 => "initialize",
            11 => "session/new",
            70 => "session/prompt",
            _ => "other",
        };
        eprintln!(
            "rpc={stage} id={id} elapsed_ms={}",
            started.elapsed().as_millis()
        );
        result.expect("bounded response wait expired")
    }
    async fn initialize(&mut self) -> Value {
        self.send(Some(10),"initialize",json!({"protocolVersion":999,"clientCapabilities":{},"clientInfo":{"name":"not-authority","version":"0"}})).await;
        let response = self.reply(10).await.0;
        assert_eq!(response["result"]["protocolVersion"], 1);
        assert_eq!(response["result"]["agentCapabilities"]["loadSession"], true);
        assert_eq!(
            response["result"]["_meta"]["acpflow/integration"]["activeRecovery"],
            false
        );
        response
    }
    async fn session(&mut self, cwd: &Path) -> String {
        self.send(Some(11), "session/new", json!({"cwd":cwd,"mcpServers":[]}))
            .await;
        self.reply(11).await.0["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn invoke(&mut self, id: u64, sid: &str, descriptor: Value) {
        self.send(
            Some(id),
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":descriptor.to_string()}]}),
        )
        .await;
    }
    async fn close(mut self) {
        drop(self.input.take());
        let status = tokio::time::timeout(Duration::from_secs(35), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            status.success(),
            "normal EOF should close the CLI successfully"
        );
    }
}
fn final_snapshot(updates: &[Value]) -> Value {
    let last = updates
        .last()
        .expect("snapshot must precede prompt response");
    assert_eq!(last["method"], "_acpflow/view");
    let view = &last["params"]["_meta"]["acpflow/integration"];
    assert!(matches!(
        view["kind"].as_str(),
        Some("current" | "projection_error")
    ));
    assert!(view["snapshot"].is_object());
    view["snapshot"].clone()
}

#[tokio::test]
async fn cli_real_execution_has_ordered_safe_progress_defined_result_and_once_only_usage() {
    let f = Fixture::new("normal");
    let mut client = WireClient::start(&f);
    let init = client.initialize().await;
    assert_eq!(
        init["result"]["_meta"]["acpflow/integration"]["catalog"][0]["workflow"],
        "independent"
    );
    let ignored = f.work.join("untrusted-missing-cwd");
    let sid = client.session(&ignored).await;
    assert!(!ignored.exists());
    client.invoke(20, &sid, f.descriptor("same-key", 4)).await;
    let (response, updates) = client.reply(20).await;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    let result = final_snapshot(&updates);
    assert_eq!(result["operation"]["status"], "succeeded");
    assert_eq!(result["operation"]["controllerPhase"], "detached");
    assert_eq!(result["output"]["structured"], json!({"tripled":12}));
    assert_eq!(result["usage"]["turns"], 1);
    assert_eq!(result["usage"]["input_tokens"]["known_sum"], 3);
    assert_eq!(result["usage"]["output_tokens"]["known_sum"], 5);
    assert_eq!(result["usage"]["cache_read_tokens"]["known_sum"], 7);
    assert_eq!(result["usage"]["cache_write_tokens"]["known_sum"], 3);
    let source = f.events();
    let mut identities = std::collections::BTreeSet::new();
    let mut previous = 0;
    for update in updates.iter().filter(|u| {
        matches!(
            u["params"]["update"]["sessionUpdate"].as_str(),
            Some("tool_call" | "tool_call_update")
        )
    }) {
        let meta = &update["params"]["update"]["_meta"]["acpflow/integration"];
        let seq = meta["seq"].as_str().unwrap().parse::<i64>().unwrap();
        assert!(seq > previous);
        previous = seq;
        assert!(identities.insert(meta["eventId"].as_str().unwrap().to_owned()));
        assert!(meta["storeId"].as_str().is_some());
        assert_eq!(meta["ordinal"], 0);
        let event = source
            .iter()
            .find(|event| Some(event.event_id.as_str()) == meta["eventId"].as_str())
            .expect("progress has an authoritative source event");
        assert_eq!(event.seq, seq);
        let (node, attempt) = update["params"]["update"]["toolCallId"]
            .as_str()
            .unwrap()
            .rsplit_once(':')
            .unwrap();
        assert_eq!(attempt.parse::<u32>().unwrap(), 1);
        assert_eq!(Some(node), event.node_instance_id.as_deref());
    }
    assert_eq!(identities.len(), 4);
    let encoded = serde_json::to_string(&updates).unwrap();
    for forbidden in [
        "content_hash",
        "prev_hash",
        "events_ref",
        "input_hash",
        "output_hash",
        "process_spawned",
        "resume_token",
        "untrusted-missing-cwd",
    ] {
        assert!(!encoded.contains(forbidden), "{forbidden}");
    }
    client.invoke(21, &sid, f.descriptor("same-key", 4)).await;
    let (same, _) = client.reply(21).await;
    assert_eq!(same["result"]["_meta"], response["result"]["_meta"]);
    assert_eq!(
        f.events()
            .iter()
            .filter(|e| e.kind == "prompt_dispatch")
            .count(),
        1
    );
    assert_eq!(f.events().iter().filter(|e| e.kind == "Start").count(), 1);
    client.invoke(22, &sid, f.descriptor("next-key", 2)).await;
    let (_, next) = client.reply(22).await;
    assert_eq!(
        final_snapshot(&next)["output"]["structured"],
        json!({"tripled":6})
    );
    assert_eq!(f.events().iter().filter(|e| e.kind == "Start").count(), 2);
    client.close().await;
}

#[tokio::test]
async fn strict_requests_init_order_and_unsupported_capabilities_do_not_admit() {
    let f = Fixture::new("normal");
    let mut client = WireClient::start(&f);
    client
        .send(
            Some(1),
            "session/new",
            json!({"cwd":f.work,"mcpServers":[]}),
        )
        .await;
    assert_eq!(
        client.reply(1).await.0["error"]["message"],
        "invalid_request"
    );
    client.initialize().await;
    let sid = client.session(&f.work).await;
    let mut extra = f.descriptor("bad", 1);
    extra["database"] = json!("untrusted.db");
    for (id, method, params) in [
        (
            30,
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":extra.to_string()}]}),
        ),
        (
            31,
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":f.descriptor("bad",1).to_string()},{"type":"text","text":"extra"}]}),
        ),
        (
            32,
            "session/new",
            json!({"cwd":f.work,"mcpServers":[{"name":"injected","command":"untrusted-program","args":[],"env":[]}]}),
        ),
        (
            33,
            "session/load",
            json!({"sessionId":"acp_00000000000000000000000000000000","cwd":f.work,"mcpServers":[]}),
        ),
        (
            34,
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":json!({"v":1,"action":"continue","operationId":"op_unknown","controllerEpoch":1}).to_string()}]}),
        ),
        (
            35,
            "session/prompt",
            json!({"sessionId":"unknown-session","prompt":[{"type":"text","text":f.descriptor("bad",1).to_string()}]}),
        ),
    ] {
        client.send(Some(id), method, params).await;
        let response = client.reply(id).await.0;
        assert!(response.get("error").is_some(), "{response}");
        assert!(
            response["error"]["data"]["correlationId"]
                .as_str()
                .is_some()
        );
    }
    assert!(f.events().is_empty());
    client.close().await;
}

#[tokio::test]
async fn failed_business_result_is_not_fabricated_success_from_end_turn() {
    let f = Fixture::new("failed");
    let mut client = WireClient::start(&f);
    client.initialize().await;
    let sid = client.session(&f.work).await;
    client.invoke(40, &sid, f.descriptor("fail", 1)).await;
    let (response, updates) = client.reply(40).await;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    assert_eq!(final_snapshot(&updates)["operation"]["status"], "failed");
    assert_eq!(
        response["result"]["_meta"]["acpflow/integration"]["operation"]["status"],
        "failed"
    );
    assert!(!f.events().iter().any(|e| e.kind == "FlowSucceeded"));
    client.close().await;
}

#[tokio::test]
async fn live_session_rejects_second_operation_then_explicitly_cancels_actual_peer() {
    let f = Fixture::new("wait");
    let mut client = WireClient::start(&f);
    client.initialize().await;
    let sid = client.session(&f.work).await;
    client.invoke(50, &sid, f.descriptor("waiting", 1)).await;
    f.prompt_active().await;
    client.invoke(51, &sid, f.descriptor("second", 2)).await;
    assert_eq!(
        client.reply(51).await.0["error"]["message"],
        "operation_busy"
    );
    assert_eq!(f.events().iter().filter(|e| e.kind == "Start").count(), 1);
    client
        .send(None, "session/cancel", json!({"sessionId":sid}))
        .await;
    let (response, updates) = client.reply(50).await;
    assert_eq!(response["result"]["stopReason"], "cancelled");
    assert_eq!(final_snapshot(&updates)["operation"]["status"], "cancelled");
    assert_eq!(
        f.events()
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        1
    );
    assert_eq!(
        f.events()
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .count(),
        1
    );
    client.close().await;
}

#[tokio::test]
async fn cli_eof_retires_authority_without_user_cancel_or_detached_claim() {
    let f = Fixture::new("wait");
    let mut client = WireClient::start(&f);
    client.initialize().await;
    let sid = client.session(&f.work).await;
    client.invoke(60, &sid, f.descriptor("lost", 1)).await;
    f.prompt_active().await;
    client.close().await;
    let events = f.events();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "IntegrationDriverQuiescing")
    );
    for forbidden in [
        "CancelRequested",
        "FlowSucceeded",
        "IntegrationDriverDetached",
    ] {
        assert!(!events.iter().any(|e| e.kind == forbidden));
    }
    let status: String = rusqlite::Connection::open(&f.db)
        .unwrap()
        .query_row("SELECT phase FROM integration_controllers", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(status, "quiescing");
}

#[tokio::test]
async fn oversized_final_output_preserves_committed_success_and_exposes_fixed_error() {
    let f = Fixture::new("large");
    let mut client = WireClient::start(&f);
    client.initialize().await;
    let sid = client.session(&f.work).await;
    client.invoke(70, &sid, f.descriptor("large", 1)).await;
    let (response, updates) = client.reply(70).await;
    assert_eq!(response["error"]["message"], "output_too_large");
    let snapshot = final_snapshot(&updates);
    assert_eq!(snapshot["operation"]["status"], "succeeded");
    assert!(snapshot["output"].is_null());
    let store = Store::open_read_only(&f.db).unwrap();
    let output = store
        .flow_output(snapshot["operation"]["flowId"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(output.structured["first"].as_str().unwrap().len(), 350000);
    assert_eq!(output.structured["second"].as_str().unwrap().len(), 350000);
    assert_eq!(output.structured["third"].as_str().unwrap().len(), 350000);
    assert_eq!(output.structured["fourth"].as_str().unwrap().len(), 350000);
    client.close().await;
}

#[tokio::test]
async fn read_only_profile_denies_inner_write_without_asking_or_auto_approving() {
    let f = Fixture::new("permission");
    let mut client = WireClient::start(&f);
    client.initialize().await;
    let sid = client.session(&f.work).await;
    client.invoke(80, &sid, f.descriptor("deny-write", 1)).await;
    let (response, updates) = client.reply(80).await;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    assert_eq!(final_snapshot(&updates)["output"]["text"], "DENIED");
    assert!(!f.work.join("must-not-write.txt").exists());
    assert!(
        !updates
            .iter()
            .any(|u| u["method"] == "session/request_permission")
    );
    client.close().await;
}

#[tokio::test]
async fn dropping_serve_future_quarantines_owned_operation() {
    let f = Fixture::new("wait");
    let (mut client, server) = tokio::io::duplex(262144);
    let (r, w) = tokio::io::split(server);
    let server = tokio::spawn(acp::serve(LaunchProfile::open(&f.profile).unwrap(), r, w));
    let mut next = 1u64;
    let mut buffer = BufReader::new(&mut client);
    async fn exchange(
        buffer: &mut BufReader<&mut tokio::io::DuplexStream>,
        id: u64,
        method: &str,
        params: Value,
    ) -> Value {
        let bytes = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        );
        buffer.get_mut().write_all(bytes.as_bytes()).await.unwrap();
        let mut line = String::new();
        buffer.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }
    exchange(
        &mut buffer,
        next,
        "initialize",
        json!({"protocolVersion":1,"clientCapabilities":{}}),
    )
    .await;
    next += 1;
    let sid = exchange(
        &mut buffer,
        next,
        "session/new",
        json!({"cwd":f.work,"mcpServers":[]}),
    )
    .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_owned();
    next += 1;
    buffer.get_mut().write_all(format!("{}\n",json!({"jsonrpc":"2.0","id":next,"method":"session/prompt","params":{"sessionId":sid,"prompt":[{"type":"text","text":f.descriptor("abort",1).to_string()}]}})).as_bytes()).await.unwrap();
    f.prompt_active().await;
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    let events = f.events();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "IntegrationDriverQuiescing")
    );
    assert!(!events.iter().any(|e| {
        [
            "CancelRequested",
            "IntegrationDriverDetached",
            "FlowSucceeded",
        ]
        .contains(&e.kind.as_str())
    }));
}
