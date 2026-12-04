#![cfg(all(feature = "integration", feature = "test-hooks"))]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        profile::{LaunchProfile, Registration},
    },
    store::Store,
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct Lab {
    _temp: tempfile::TempDir,
    root: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    revision: String,
}
fn lab(wait: bool) -> Lab {
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let db = root.join("engine.db");
    let private = root.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    let profile = private.join("profile.json");
    let definition = json!({"acpflow_version":"1","flow":{"id":"external-wire","contract_version":"1","input_schema":{"type":"object","required":["value"],"properties":{"value":{"type":"integer"}},"additionalProperties":false},"outputs":[{"name":"answer","from":"nodes.compute.output.structured.answer"}]},"runtimes":{"peer":{"command":env!("CARGO_BIN_EXE_acp-test-agent")}},"nodes":[{"id":"read","type":"agent","runtime":"peer","input":{"template":if wait {"wait"}else{"hello"}},"output_contract":{"structured":"none"}},{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return {answer: input.value+1};","limits":{"timeout_ms":3000}}],"edges":[{"id":"s","from":"start","to":"read"},{"id":"n","from":"read","to":"compute"},{"id":"e","from":"compute","to":"end"}]});
    let file = root.join("workflow.json");
    std::fs::write(&file, serde_json::to_vec(&definition).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&file).unwrap();
    let catalog = LaunchProfile::provision(
        &profile,
        &db,
        &[Registration {
            id: "demo",
            definition: &definition,
            workspace: &root,
        }],
        Some(std::path::Path::new(env!(
            "CARGO_BIN_EXE_acpflow-code-worker"
        ))),
    )
    .unwrap();
    Lab {
        _temp: temp,
        root,
        db,
        profile,
        revision: catalog[0].revision.clone(),
    }
}
type Reader = BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>;
type Writer = tokio::io::WriteHalf<tokio::io::DuplexStream>;
async fn send(w: &mut Writer, id: Option<u32>, method: &str, params: Value) {
    let mut value = json!({"jsonrpc":"2.0","method":method,"params":params});
    if let Some(id) = id {
        value["id"] = json!(id);
    }
    let mut bytes = serde_json::to_vec(&value).unwrap();
    bytes.push(b'\n');
    w.write_all(&bytes).await.unwrap();
}
async fn response(r: &mut Reader, id: u32) -> (Value, Vec<Value>) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut notes = Vec::new();
        loop {
            let mut line = String::new();
            assert!(r.read_line(&mut line).await.unwrap() > 0);
            let value: Value = serde_json::from_str(&line).unwrap();
            if value["id"] == id {
                return (value, notes);
            }
            notes.push(value);
        }
    })
    .await
    .unwrap()
}
fn start(lab: &Lab, key: &str) -> Value {
    json!({"v":1,"action":"start","workflow":"demo","revision":lab.revision,"input":{"value":10},"idempotencyKey":key})
}
fn prompt(sid: &str, invocation: Value) -> Value {
    json!({"sessionId":sid,"prompt":[{"type":"text","text":serde_json::to_string(&invocation).unwrap()}]})
}
async fn connection(
    lab: &Lab,
) -> (
    Reader,
    Writer,
    tokio::task::JoinHandle<acpflow::integration::wire::Disconnect>,
    String,
) {
    let (client, server) = tokio::io::duplex(1024 * 1024);
    let (r, w) = tokio::io::split(server);
    let profile = LaunchProfile::open(&lab.profile).unwrap();
    let task = tokio::spawn(acp::serve(profile, r, w));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    send(
        &mut w,
        Some(1),
        "initialize",
        json!({"protocolVersion":999,"clientCapabilities":{}}),
    )
    .await;
    let (init, _) = response(&mut r, 1).await;
    assert_eq!(init["result"]["protocolVersion"], 1);
    assert_eq!(init["result"]["agentCapabilities"]["loadSession"], true);
    assert_eq!(
        init["result"]["_meta"]["acpflow/integration"]["catalog"][0]["revision"],
        lab.revision
    );
    send(
        &mut w,
        Some(2),
        "session/new",
        json!({"cwd":lab.root.join("must-not-create"),"mcpServers":[]}),
    )
    .await;
    let (new, _) = response(&mut r, 2).await;
    let sid = new["result"]["sessionId"].as_str().unwrap().to_owned();
    assert!(!lab.root.join("must-not-create").exists());
    (r, w, task, sid)
}

#[tokio::test]
async fn actual_agent_code_final_output_progress_usage_and_replay() {
    let lab = lab(false);
    let (mut r, mut w, task, sid) = connection(&lab).await;
    let invocation = start(&lab, "one");
    send(
        &mut w,
        Some(3),
        "session/prompt",
        prompt(&sid, invocation.clone()),
    )
    .await;
    let (done, notes) = response(&mut r, 3).await;
    assert_eq!(done["result"]["stopReason"], "end_turn");
    assert_eq!(
        done["result"]["_meta"]["acpflow/integration"]["pending"],
        false
    );
    let final_note = notes.last().unwrap();
    assert_eq!(final_note["method"], "_acpflow/view");
    let view = &final_note["params"]["_meta"]["acpflow/integration"];
    assert_eq!(view["kind"], "current");
    let snapshot = view["snapshot"].clone();
    assert_eq!(snapshot["operation"]["status"], "succeeded");
    assert_eq!(snapshot["operation"]["controllerPhase"], "detached");
    assert_eq!(snapshot["output"]["structured"], json!({"answer":11}));
    assert_eq!(snapshot["usage"]["turns"], 1);
    assert_eq!(snapshot["usage"]["input_tokens"]["known_sum"], 3);
    assert_eq!(snapshot["usage"]["output_tokens"]["known_sum"], 5);
    assert_eq!(
        notes
            .iter()
            .filter(|n| n["params"]["update"]["sessionUpdate"] == "tool_call")
            .count(),
        2
    );
    assert_eq!(
        notes
            .iter()
            .filter(|n| n["params"]["update"]["sessionUpdate"] == "tool_call_update")
            .count(),
        2
    );
    let raw = serde_json::to_string(&notes).unwrap();
    for forbidden in [
        "content_hash",
        "input_hash",
        "output_hash",
        "events_ref",
        "process_spawned",
        "argv",
        "hello world",
    ] {
        assert!(!raw.contains(forbidden), "{forbidden}");
    }
    send(&mut w, Some(4), "session/prompt", prompt(&sid, invocation)).await;
    let (again, replay) = response(&mut r, 4).await;
    assert_eq!(again["result"]["_meta"], done["result"]["_meta"]);
    assert_eq!(replay.len(), 0); // original final projection was already flushed.
    let store = Store::open_read_only(&lab.db).unwrap();
    let events = store.events(None).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "prompt_dispatch")
            .count(),
        1
    );
    assert_eq!(events.iter().filter(|e| e.kind == "Start").count(), 1);
    w.shutdown().await.unwrap();
    assert_eq!(
        task.await.unwrap(),
        acpflow::integration::wire::Disconnect::Eof
    );
}

#[tokio::test]
async fn rejected_capabilities_do_not_admit_operations() {
    let lab = lab(false);
    let (mut r, mut w, task, sid) = connection(&lab).await;
    for (id, method, params) in [
        (
            3,
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"image","data":"AAAA","mimeType":"image/png"}]}),
        ),
        (
            4,
            "session/new",
            json!({"cwd":"/","mcpServers":[{"name":"bad","command":"untrusted","args":[],"env":[]}]}),
        ),
        (
            5,
            "session/load",
            json!({"sessionId":"acp_00000000000000000000000000000000","cwd":"/","mcpServers":[]}),
        ),
        (
            6,
            "session/prompt",
            prompt(
                &sid,
                json!({"v":1,"action":"start","workflow":"demo","revision":lab.revision,"input":{"value":10},"idempotencyKey":"key","command":"untrusted"}),
            ),
        ),
    ] {
        send(&mut w, Some(id), method, params).await;
        assert!(response(&mut r, id).await.0.get("error").is_some());
    }
    assert!(
        Store::open_read_only(&lab.db)
            .unwrap()
            .events(None)
            .unwrap()
            .is_empty()
    );
    w.shutdown().await.unwrap();
    task.await.unwrap();
}

async fn ready(lab: &Lab) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if std::fs::read_to_string(lab.root.join("order"))
                .unwrap_or_default()
                .contains("start:wait")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn explicit_cancel_reaches_actual_running_engine() {
    let lab = lab(true);
    let (mut r, mut w, task, sid) = connection(&lab).await;
    send(
        &mut w,
        Some(3),
        "session/prompt",
        prompt(&sid, start(&lab, "cancel")),
    )
    .await;
    ready(&lab).await;
    send(&mut w, None, "session/cancel", json!({"sessionId":sid})).await;
    let (done, _) = response(&mut r, 3).await;
    assert_eq!(done["result"]["stopReason"], "cancelled");
    assert_eq!(
        done["result"]["_meta"]["acpflow/integration"]["operation"]["status"],
        "cancelled"
    );
    let events = Store::open_read_only(&lab.db)
        .unwrap()
        .events(None)
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "CancelRequested")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .count(),
        1
    );
    w.shutdown().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn stdio_eof_quarantines_without_business_cancel_or_cleanup_claim() {
    let lab = lab(true);
    let (_r, mut w, task, sid) = connection(&lab).await;
    send(
        &mut w,
        Some(3),
        "session/prompt",
        prompt(&sid, start(&lab, "eof")),
    )
    .await;
    ready(&lab).await;
    w.shutdown().await.unwrap();
    task.await.unwrap();
    let store = Store::open_read_only(&lab.db).unwrap();
    let events = store.events(None).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "IntegrationDriverQuiescing")
    );
    assert!(!events.iter().any(|e| {
        [
            "CancelRequested",
            "FlowSucceeded",
            "IntegrationDriverDetached",
        ]
        .contains(&e.kind.as_str())
    }));
}
