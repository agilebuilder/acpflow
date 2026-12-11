//! Inert independent regression: original approval reject/end branch only.
//! No original203/b86 modification, positive SQL, native proof or runtime hook.
#![cfg(all(windows, feature = "integration"))]
use acpflow::{
    integration::{profile::LaunchProfile, upgrade},
    store::Store,
};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};
const META: &str = "acpflow/integration";
const WAIT: Duration = Duration::from_secs(45);
fn input(name: &str) -> PathBuf {
    let p = PathBuf::from(std::env::var_os(name).expect("reviewed fixture input required"));
    assert!(p.is_absolute() && p.is_file());
    dunce::canonicalize(p).unwrap()
}
async fn cli(args: Vec<OsString>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-acp"));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    assert!(
        tokio::time::timeout(Duration::from_secs(25), command.spawn().unwrap().wait())
            .await
            .unwrap()
            .unwrap()
            .success(),
        "fixture CLI setup failed"
    );
}
struct Fixture {
    root: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    host: PathBuf,
}
impl Fixture {
    async fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-approval-bypass-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _preserved = temp.keep();
        eprintln!("APPROVAL_BYPASS_TASK_ROOT={}", root.display());
        let protected = root.join("protected");
        LaunchProfile::create_directory(&protected).unwrap();
        let launcher = root.join("launcher.exe");
        let peer = root.join("question-peer.py");
        let worker = root.join("worker.exe");
        std::fs::copy(input("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
        std::fs::copy(input("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        std::fs::copy(input("M3_PLAIN_CODE_WORKER"), &worker).unwrap();
        std::fs::write(root.join("output.schema.json"), serde_json::to_vec(&json!({"type":"object","properties":{"action":{"type":"string"},"choice":{"type":"string"}},"required":["action","choice"],"additionalProperties":false})).unwrap()).unwrap();
        // Same original third-fixture topology, ordinary Code3000ms and output.
        let definition = root.join("flow.json");
        std::fs::write(&definition, serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"acp_mixed_independent","contract_version":"1","outputs":[{"name":"approved","from":"nodes.ticket.output.structured.approved"}]},
          "runtimes":{"peer":{"command":input("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",peer,"replay",root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
          "nodes":[{"id":"ticket","type":"approval","input":{"template":"Synthetic approval controls whether work runs."},"approve_edge":"allow","reject_edge":"deny"},
            {"id":"worker","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Choose a synthetic public value."},"output_contract":{"structured":"json_final","schema_ref":"output.schema.json"},"limits":{"timeout":"30s"}},
            {"id":"compute","type":"code","input":{"source":"nodes.worker.output"},"code":"if(input.node_id !== 'worker' || input.envelope_version !== '1' || !input.usage || input.stop_reason !== 'end_turn') throw new Error('missing complete envelope'); return {choice:input.structured.choice};","limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}}],
          "edges":[{"id":"begin","from":"start","to":"ticket"},{"id":"allow","from":"ticket","to":"worker"},{"id":"deny","from":"ticket","to":"end"},{"id":"transform","from":"worker","to":"compute"},{"id":"end","from":"compute","to":"end"}]})).unwrap()).unwrap();
        let questions = root.join("questions.json");
        std::fs::write(&questions, serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{"pick":{"non_secret":true,"schema":{"type":"object","properties":{"choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]}}}}})).unwrap()).unwrap();
        let db = root.join("engine.db");
        let mut store = Store::open(&db).unwrap();
        store.enable_integration().unwrap();
        store.enable_integration_questions().unwrap();
        drop(store);
        upgrade::guard2(&db, &protected.join("before.db")).unwrap();
        let host = protected.join("mixed.json");
        let profile = protected.join("profile.json");
        cli(vec![
            "plain-code-host".into(),
            "--db".into(),
            db.clone().into_os_string(),
            "--node".into(),
            "worker".into(),
            "--launcher".into(),
            launcher.into_os_string(),
            "--out".into(),
            host.clone().into_os_string(),
            "--code-worker".into(),
            worker.into_os_string(),
        ])
        .await;
        cli(vec![
            "init".into(),
            "--db".into(),
            db.clone().into_os_string(),
            "--profile".into(),
            profile.clone().into_os_string(),
            "--definition".into(),
            definition.into_os_string(),
            "--workspace".into(),
            root.clone().into_os_string(),
            "--workflow".into(),
            "acp_mixed_independent".into(),
            "--interaction".into(),
            "general_input".into(),
            "--questions".into(),
            questions.into_os_string(),
            "--plain-code-host".into(),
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
    fn store(&self) -> Store {
        Store::open_read_only(&self.db).unwrap()
    }
    fn machine(&self) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(&self.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
    }
    fn operation(&self) -> (String, String) {
        let c = self.machine();
        assert_eq!(
            c.query_row("SELECT count(*) FROM integration_operations", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        c.query_row(
            "SELECT operation_id,flow_id FROM integration_operations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }
    fn no_work(&self) {
        assert_eq!(
            self.machine()
                .query_row("SELECT count(*) FROM code_runs", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(
            !self
                .store()
                .events(None)
                .unwrap()
                .iter()
                .any(|e| e.kind.starts_with("Code"))
        );
        match std::fs::read_to_string(self.root.join("trace.jsonl")) {
            Ok(s) => assert!(s.is_empty(), "unexpected Runtime trace"),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
        }
    }
    fn events(&self) -> String {
        acpflow::event::encode(&self.store().events(None).unwrap()).unwrap()
    }
    fn closed(&self, op: &str, flow: &str) {
        let store = self.store();
        store.verify_chain().unwrap();
        acpflow::recovery::scan(&store).unwrap();
        assert!(store.agent_launches(flow).unwrap().is_empty());
        let events = store.events(Some(flow)).unwrap();
        let q: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .collect();
        let d: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .collect();
        assert_eq!(q.len(), 1);
        assert_eq!(d.len(), 1);
        assert!(q[0].seq < d[0].seq);
        assert_eq!(d[0].payload["operation_id"], op);
        assert_eq!(d[0].payload["controller_epoch"], 1);
        assert_eq!(
            store.flow(flow).unwrap().status,
            acpflow::state::FlowStatus::Succeeded
        );
        assert_eq!(self.machine().query_row("SELECT count(*) FROM node_instances WHERE flow_instance_id=?1 AND node_id='compute'", [flow], |r|r.get::<_,i64>(0)).unwrap(),0);
        drop(existing_driver_lock(&self.db, op));
        drop(existing_driver_lock(&self.db, flow));
        self.no_work();
    }
}
fn existing_driver_lock(database: &Path, id: &str) -> std::fs::File {
    let canonical = std::fs::canonicalize(database).unwrap();
    let path = canonical
        .parent()
        .unwrap()
        .join("locks")
        .join(acpflow::event::digest(
            canonical.to_string_lossy().as_bytes(),
        ))
        .join(format!("{}.lock", acpflow::event::digest(id.as_bytes())));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    fs2::FileExt::try_lock_exclusive(&file).unwrap();
    file
}
struct Client {
    child: Child,
    writer: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
    sid: String,
    workflow: String,
    revision: String,
}
impl Client {
    async fn open(f: &Fixture) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow-acp"));
        command
            .args(["serve", "--profile"])
            .arg(&f.profile)
            .arg("--plain-code-host")
            .arg(&f.host)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().unwrap();
        let writer = child.stdin.take();
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut x = Self {
            child,
            writer,
            reader,
            sid: String::new(),
            workflow: String::new(),
            revision: String::new(),
        };
        let r=x.rpc(1,"initialize",json!({"protocolVersion":1,"clientCapabilities":{"elicitation":{"form":{}}},"_meta":{META:{"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"interactions":true}}})).await;
        assert!(r.get("error").is_none(), "initialize rejected");
        let catalog = r["result"]["_meta"][META]["catalog"].as_array().unwrap();
        assert_eq!(catalog.len(), 1);
        x.workflow = catalog[0]["workflow"].as_str().unwrap().into();
        x.revision = catalog[0]["revision"].as_str().unwrap().into();
        let r = x
            .rpc(2, "session/new", json!({"cwd":f.root,"mcpServers":[]}))
            .await;
        assert!(r.get("error").is_none(), "session rejected");
        x.sid = r["result"]["sessionId"].as_str().unwrap().into();
        x
    }
    async fn rpc(&mut self, id: i64, method: &str, params: Value) -> Value {
        let mut bytes =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
                .unwrap();
        bytes.push(b'\n');
        let writer = self.writer.as_mut().unwrap();
        writer.write_all(&bytes).await.unwrap();
        writer.flush().await.unwrap();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(WAIT, self.reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert!(
                n > 0 && line.len() <= 1024 * 1024,
                "bounded ACP response missing"
            );
            let frame: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(frame["jsonrpc"], "2.0");
            if frame["id"] == id && frame.get("method").is_none() {
                return frame;
            }
        }
    }
    fn start(&self) -> Value {
        json!({"v":1,"action":"start","workflow":self.workflow,"revision":self.revision,"input":{},"idempotencyKey":"bypass"})
    }
    async fn prompt(&mut self, id: i64, request: Value) -> Value {
        self.rpc(
            id,
            "session/prompt",
            json!({"sessionId":self.sid,"prompt":[{"type":"text","text":request.to_string()}]}),
        )
        .await
    }
    async fn inspect(&mut self, id: i64, op: &str) -> Value {
        self.rpc(
            id,
            "_acpflow/operation",
            json!({"v":1,"sessionId":self.sid,"operationId":op}),
        )
        .await
    }
    async fn close(mut self) {
        self.writer.take();
        let mut tail = String::new();
        let (status, read) = tokio::time::timeout(WAIT, async {
            tokio::join!(self.child.wait(), self.reader.read_to_string(&mut tail))
        })
        .await
        .unwrap();
        read.unwrap();
        assert!(status.unwrap().success(), "ACP normal close failed");
        for line in tail.lines() {
            let _: Value = serde_json::from_str(line).unwrap();
        }
    }
}
fn prompt_status(frame: &Value, status: &str, stage: &str) {
    assert!(frame.get("error").is_none(), "RPC failed at {stage}");
    assert_eq!(frame["result"]["stopReason"], "end_turn");
    assert_eq!(
        frame["result"]["_meta"][META]["operation"]["status"],
        status
    );
}
fn final_view(frame: &Value) {
    assert!(frame.get("error").is_none(), "terminal read refused");
    assert_eq!(frame["result"]["operation"]["status"], "succeeded");
    assert_eq!(frame["result"]["operation"]["controllerPhase"], "detached");
    assert_eq!(
        frame["result"]["output"]["structured"],
        json!({"approved":false})
    );
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "exact reviewed owning carrier, actual no-hooks ACP and assets required"]
async fn independent_approval_reject_bypasses_absent_code_and_readonly_replays() {
    let f = Fixture::new().await;
    let mut c = Client::open(&f).await;
    let start = c.start();
    prompt_status(
        &c.prompt(10, start.clone()).await,
        "waiting_human",
        "initial10",
    );
    let (op, flow) = f.operation();
    let view = c.inspect(11, &op).await;
    assert_eq!(view["result"]["operation"]["status"], "waiting_human");
    let requests = f.store().pending_approvals(Some(&flow)).unwrap();
    assert_eq!(requests.len(), 1);
    let p = &requests[0];
    assert_eq!(p.kind, "approval");
    let request = json!({"v":1,"action":"decide","operationId":op,"controllerEpoch":1,"requestId":p.request_id,"generation":p.generation,"decision":"reject"});
    let decision = c
        .rpc(
            12,
            "_acpflow/decision",
            json!({"sessionId":c.sid,"request":request}),
        )
        .await;
    assert!(decision.get("error").is_none(), "decision12 rejected");
    f.no_work();
    prompt_status(
        &c.prompt(
            13,
            json!({"v":1,"action":"continue","operationId":op,"controllerEpoch":1}),
        )
        .await,
        "succeeded",
        "continue13",
    );
    final_view(&c.inspect(14, &op).await);
    f.closed(&op, &flow);
    c.close().await;
    // A new actual server/session observes historical success, never executes.
    let before = f.events();
    let mut replay = Client::open(&f).await;
    assert!(replay.start() == start, "catalog identity changed");
    prompt_status(&replay.prompt(10, start).await, "succeeded", "historical10");
    final_view(&replay.inspect(11, &op).await);
    assert!(f.events() == before, "historical replay changed events");
    f.no_work();
    f.closed(&op, &flow);
    replay.close().await;
    assert!(f.events() == before, "normal replay close changed events");
    f.no_work();
}
