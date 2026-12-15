#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        conversation::RetentionPolicy,
        facade::{Caller, Integration},
        profile::{LaunchProfile, Registration},
        replay::ReplayError,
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
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let dir = root.join("private");
    LaunchProfile::create_directory(&dir).unwrap();
    let file = root.join("flow.json");
    std::fs::write(&file,json!({"acpflow_version":"1","flow":{"id":"expiration","contract_version":"1","outputs":[{"name":"n","from":"nodes.compute.output.structured.n"}]},"runtimes":{},"nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":"return {n: input.n};","limits":{"timeout_ms":5000}}],"edges":[{"id":"s","from":"start","to":"compute"},{"id":"e","from":"compute","to":"end"}]}).to_string()).unwrap();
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
    id
}
#[tokio::test]
async fn legitimate_window_expires_with_owned_restart_and_no_replay_writes() {
    for policy in [
        RetentionPolicy::new(1, 1024 * 1024).unwrap(),
        RetentionPolicy::new(1024, 1).unwrap(),
    ] {
        let mut l = lab();
        let c = l
            .api
            .new_conversation_with_retention(&l.caller, policy)
            .unwrap();
        let id = run(&mut l, &c, "first").await;
        let before = events(&l);
        let h = l.api.conversation_history(&l.caller, &c).unwrap();
        let expired = match l.api.events(&l.caller, &id, None, 128) {
            Err(ReplayError::CursorExpired(v)) => v,
            _ => panic!("genuine bounded source must expire"),
        };
        assert_eq!(expired.retained_floor, h.excluded_through[&id]);
        assert_eq!(expired.snapshot.usage.turns, 0);
        assert_eq!(
            serde_json::to_value(&expired.snapshot).unwrap()["output"]["structured"],
            json!({"n":9})
        );
        let page = l
            .api
            .events(&l.caller, &id, Some(&expired.restart), 128)
            .unwrap();
        assert!(page.caught_up);
        assert!(page.items.is_empty());
        assert_eq!(before, events(&l));
        let late = run(&mut l, &c, "second").await;
        assert_ne!(id, late);
        let expired = match l.api.events(&l.caller, &id, None, 128) {
            Err(ReplayError::CursorExpired(v)) => v,
            _ => panic!("old source must stay expired"),
        };
        let page = l
            .api
            .events(&l.caller, &id, Some(&expired.restart), 128)
            .unwrap();
        assert!(page.caught_up);
        assert_eq!(page.snapshot.operation.operation_id, id);
    }
}
#[tokio::test]
async fn native_expiration_flushes_separate_view_before_strict_error_and_reuses_id() {
    let mut l = lab();
    let c = l
        .api
        .new_conversation_with_retention(&l.caller, RetentionPolicy::new(1, 1024 * 1024).unwrap())
        .unwrap();
    let id = run(&mut l, &c, "native").await;
    let (server, client) = tokio::io::duplex(2 * 1024 * 1024);
    let (sr, sw) = tokio::io::split(server);
    let serve = tokio::spawn(acp::serve(LaunchProfile::open(&l.profile).unwrap(), sr, sw));
    let (cr, mut cw) = tokio::io::split(client);
    let mut cr = BufReader::new(cr);
    async fn rpc<W: tokio::io::AsyncWrite + Unpin, R: tokio::io::AsyncBufRead + Unpin>(
        w: &mut W,
        r: &mut R,
        id: u32,
        method: &str,
        params: Value,
    ) -> (Value, Vec<Value>) {
        let mut bytes = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
            .to_string()
            .into_bytes();
        bytes.push(b'\n');
        w.write_all(&bytes).await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut notes = Vec::new();
            loop {
                let mut line = String::new();
                assert!(r.read_line(&mut line).await.unwrap() > 0);
                let v: Value = serde_json::from_str(&line).unwrap();
                if v["id"] == id {
                    return (v, notes);
                }
                notes.push(v);
            }
        })
        .await
        .unwrap()
    }
    let (init, _) = rpc(
        &mut cw,
        &mut cr,
        1,
        "initialize",
        json!({"protocolVersion":1,"clientCapabilities":{}}),
    )
    .await;
    assert!(init.get("result").is_some());
    let (new, _) = rpc(
        &mut cw,
        &mut cr,
        2,
        "session/new",
        json!({"cwd":"/no-authority","mcpServers":[]}),
    )
    .await;
    let sid = new["result"]["sessionId"].as_str().unwrap();
    let before = events(&l);
    let (error, notes) = rpc(
        &mut cw,
        &mut cr,
        3,
        "_acpflow/events",
        json!({"v":1,"sessionId":sid,"operationId":id,"after":null,"limit":128}),
    )
    .await;
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["method"], "_acpflow/view");
    let view = &notes[0]["params"]["_meta"]["acpflow/integration"];
    assert_eq!(view["kind"], "cursor_expired");
    assert_eq!(view["operationId"], id);
    assert_eq!(error["error"]["data"]["code"], "cursor_expired");
    assert_eq!(error["error"]["code"], -32020);
    assert_eq!(error["error"]["data"].as_object().unwrap().len(), 4);
    let (page, notes) = rpc(
        &mut cw,
        &mut cr,
        3,
        "_acpflow/events",
        json!({"v":1,"sessionId":sid,"operationId":id,"after":view["restart"],"limit":128}),
    )
    .await;
    assert!(notes.is_empty());
    assert_eq!(page["result"]["caughtUp"], true);
    assert_eq!(before, events(&l));
    cw.shutdown().await.unwrap();
    drop(cw);
    tokio::time::timeout(Duration::from_secs(10), serve)
        .await
        .unwrap()
        .unwrap();
}
