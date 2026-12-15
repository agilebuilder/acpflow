#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        conversation::RetentionPolicy,
        facade::{Caller, Integration},
        profile::{LaunchProfile, Registration},
        request::Request,
    },
    store::Store,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
struct Lab {
    _temp: tempfile::TempDir,
    db: PathBuf,
    profile: PathBuf,
    api: Integration,
    caller: Caller,
    revision: String,
}
fn lab() -> Lab {
    lab_nodes(1)
}
fn lab_nodes(count: usize) -> Lab {
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let dir = root.join("private");
    LaunchProfile::create_directory(&dir).unwrap();
    let file = root.join("flow.json");
    let nodes:Vec<_>=(0..count).map(|n|json!({"id":format!("compute{n}"),"type":"code","input":{"source":"flow.input"},"code":"return {n: input.n};","limits":{"timeout_ms":5000}})).collect();
    let mut edges = vec![json!({"id":"start","from":"start","to":"compute0"})];
    for n in 1..count {
        edges.push(json!({"id":format!("edge{n}"),"from":format!("compute{}",n-1),"to":format!("compute{n}")}));
    }
    edges.push(json!({"id":"end","from":format!("compute{}",count-1),"to":"end"}));
    std::fs::write(&file,json!({"acpflow_version":"1","flow":{"id":"expiration","contract_version":"1","outputs":[{"name":"n","from":format!("nodes.compute{}.output.structured.n",count-1)}]},"runtimes":{},"nodes":nodes,"edges":edges}).to_string()).unwrap();
    let loaded = LoadedDefinition::load(&file).unwrap();
    let profile = dir.join("profile.json");
    let db = root.join("state.db");
    let catalog = LaunchProfile::provision(
        &profile,
        &db,
        &[Registration {
            id: "expiration",
            definition: &loaded,
            workspace: &root,
        }],
        Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
    )
    .unwrap();
    let launch = LaunchProfile::open(&profile).unwrap();
    let (api, caller) = launch.connect().unwrap();
    Lab {
        _temp: temp,
        db,
        profile,
        api,
        caller,
        revision: catalog[0].revision.clone(),
    }
}
fn start(l: &Lab, key: &str) -> Request {
    Request::parse(json!({"v":1,"action":"start","workflow":"expiration","revision":l.revision,"input":{"n":9},"idempotencyKey":key}).to_string().as_bytes()).unwrap()
}
fn events(l: &Lab) -> Value {
    serde_json::to_value(Store::open_read_only(&l.db).unwrap().events(None).unwrap()).unwrap()
}
async fn run(
    l: &mut Lab,
    c: &acpflow::integration::conversation::Conversation,
    key: &str,
) -> String {
    let mut receipt = l
        .api
        .start_in_conversation(&l.caller, c, &start(l, key))
        .unwrap();
    let id = receipt.view.operation_id;
    let outcome = receipt
        .controller
        .as_mut()
        .unwrap()
        .drive(
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .await
        .unwrap();
    assert_eq!(outcome.status,acpflow::state::FlowStatus::Succeeded,"{}",serde_json::to_string(&Store::open_read_only(&l.db).unwrap().events(Some(&receipt.view.flow_id)).unwrap().iter().map(|e|json!({"kind":e.kind,"code":e.payload["code"],"error_class":e.payload["error_class"],"reason_code":e.payload["reason_code"]})).collect::<Vec<_>>()).unwrap());
    id
}

struct Client {
    input: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    output: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    task: tokio::task::JoinHandle<acpflow::integration::wire::Disconnect>,
}
impl Client {
    async fn new(l: &Lab) -> Self {
        let (server, client) = tokio::io::duplex(2 * 1024 * 1024);
        let (sr, sw) = tokio::io::split(server);
        let task = tokio::spawn(acp::serve(LaunchProfile::open(&l.profile).unwrap(), sr, sw));
        let (r, w) = tokio::io::split(client);
        let mut c = Self {
            input: w,
            output: BufReader::new(r),
            task,
        };
        let (init, _) = c
            .rpc(
                1,
                "initialize",
                json!({"protocolVersion":1,"clientCapabilities":{}}),
            )
            .await;
        assert_eq!(init["result"]["agentCapabilities"]["loadSession"], true);
        c
    }
    async fn rpc(&mut self, id: u32, method: &str, params: Value) -> (Value, Vec<(String, Value)>) {
        let mut bytes = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
            .to_string()
            .into_bytes();
        bytes.push(b'\n');
        self.input.write_all(&bytes).await.unwrap();
        tokio::time::timeout(Duration::from_secs(60), async {
            let mut notes = Vec::new();
            loop {
                let mut line = String::new();
                assert!(
                    self.output.read_line(&mut line).await.unwrap() > 0,
                    "peer closed"
                );
                let v: Value = serde_json::from_str(&line).unwrap();
                if v["id"] == id {
                    return (v, notes);
                }
                notes.push((line, v));
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{method} deadline exceeded"))
    }
    async fn close(mut self) {
        self.input.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .unwrap()
            .unwrap();
    }
}
#[tokio::test]
async fn native_live_load_exact_canonical_bytes_and_new_caller_read_only_reload() {
    let l = lab();
    let mut c = Client::new(&l).await;
    let (n, _) = c
        .rpc(
            2,
            "session/new",
            json!({"cwd":"/untrusted","mcpServers":[]}),
        )
        .await;
    let sid = n["result"]["sessionId"].as_str().unwrap().to_owned();
    let invocation = json!({"v":1,"action":"start","workflow":"expiration","revision":l.revision,"input":{"n":12,"token":"PRIVATE_START","copy":"PRIVATE_START"},"idempotencyKey":"live"});
    let (done, live) = c
        .rpc(
            3,
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":invocation.to_string()}]}),
        )
        .await;
    assert!(done.get("result").is_some(), "{done}");
    let live: Vec<_> = live
        .iter()
        .filter(|(_, v)| v["method"] == "session/update")
        .map(|(line, _)| line.clone())
        .collect();
    assert_eq!(live.len(), 4);
    assert!(!live.join("").contains("PRIVATE_START"));
    c.close().await;
    let before = events(&l);
    let mut restored = Client::new(&l).await;
    let (result, loaded) = restored
        .rpc(
            3,
            "session/load",
            json!({"sessionId":sid,"cwd":"/other-untrusted","mcpServers":[]}),
        )
        .await;
    assert!(result.get("result").is_some(), "{result}");
    assert_eq!(
        result["result"]["_meta"]["acpflow/integration"]["readOnly"],
        true
    );
    let replay: Vec<_> = loaded
        .iter()
        .filter(|(_, v)| v["method"] == "session/update")
        .map(|(line, _)| line.clone())
        .collect();
    assert_eq!(live, replay);
    assert_eq!(loaded.last().unwrap().1["method"], "_acpflow/view");
    assert_eq!(
        loaded.last().unwrap().1["params"]["_meta"]["acpflow/integration"]["readOnly"],
        true
    );
    assert_eq!(before, events(&l));
    let (reload, notes) = restored
        .rpc(
            4,
            "session/load",
            json!({"sessionId":sid,"cwd":"/","mcpServers":[]}),
        )
        .await;
    assert!(reload.get("result").is_some());
    assert_eq!(
        notes
            .iter()
            .filter(|(_, v)| v["method"] == "session/update")
            .count(),
        4
    );
    assert_eq!(before, events(&l));
    restored.close().await;
}
#[tokio::test]
async fn native_load_preflights_missing_and_legitimately_expired_history_without_frames() {
    for marked in [false, true] {
        let mut l = lab();
        let c = l
            .api
            .new_conversation_with_retention(&l.caller, RetentionPolicy::new(1, 1).unwrap())
            .unwrap();
        let command = start(&l, "source");
        let mut receipt = if marked {
            l.api
                .start_in_conversation(&l.caller, &c, &command)
                .unwrap()
        } else {
            l.api.start(&l.caller, &command).unwrap()
        };
        receipt
            .controller
            .as_mut()
            .unwrap()
            .drive(
                Arc::new(|_| Ok(())),
                Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
            )
            .await
            .unwrap();
        let before = events(&l);
        let mut peer = Client::new(&l).await;
        let (error, notes) = peer
            .rpc(
                3,
                "session/load",
                json!({"sessionId":c.id(),"cwd":"/","mcpServers":[]}),
            )
            .await;
        assert_eq!(error["error"]["data"]["code"], "history_unavailable");
        assert!(notes.is_empty());
        assert_eq!(before, events(&l));
        peer.close().await;
    }
}
#[tokio::test]
async fn full_native_load_streams_more_than_queue_frame_capacity() {
    let mut l = lab_nodes(16);
    let c = l.api.new_conversation(&l.caller).unwrap();
    for n in 0..8 {
        run(&mut l, &c, &format!("many{n}")).await;
    }
    let expected = l.api.conversation_history(&l.caller, &c).unwrap();
    assert!(expected.complete);
    assert!(
        expected.items.len() > acpflow::integration::wire::MAX_EVENTS,
        "actual canonical items: {}",
        expected.items.len()
    );
    let before = events(&l);
    let mut peer = Client::new(&l).await;
    let (done, notes) = peer
        .rpc(
            3,
            "session/load",
            json!({"sessionId":c.id(),"cwd":"/","mcpServers":[]}),
        )
        .await;
    assert!(done.get("result").is_some(), "{done}");
    let actual: Vec<_> = notes
        .iter()
        .filter(|(_, v)| v["method"] == "session/update")
        .map(|(line, _)| line.as_bytes().to_vec())
        .collect();
    assert_eq!(
        actual,
        expected
            .items
            .iter()
            .map(|i| i.encoded_bytes().unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(before, events(&l));
    peer.close().await;
}
