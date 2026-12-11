//! Independent v0.16 public ACP CLI tests, DRAFT: never compiled/executed.
//! Own v0.15 fixture and direct JSON-lines reader adapted to real child pipes.
//! No root/other-author assertions, producer parser, fake Authority or SQL writes.
//! Code B calibration draft: four ignored groups; only first may be selected.
//! One original 180s case / 240s whole needs separate build/command authorization.
//! Original203 and four red receipts remain unchanged; no runtime has run this file.
//! Does not qualify active-Code cancellation or uncertain Code/native/D commits.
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
fn pinned_input(name: &str) -> PathBuf {
    let p = PathBuf::from(std::env::var_os(name).expect("reviewed fixture input required"));
    assert!(p.is_absolute() && p.is_file());
    dunce::canonicalize(p).unwrap()
}
async fn cli(args: Vec<OsString>) -> bool {
    cli_at(Path::new(env!("CARGO_BIN_EXE_acpflow-acp")), args).await
}
async fn cli_at(binary: &Path, args: Vec<OsString>) -> bool {
    let mut c = Command::new(binary);
    c.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(25), c.spawn().unwrap().wait())
        .await
        .unwrap()
        .unwrap()
        .success()
}
struct Fixture {
    root: PathBuf,
    db: PathBuf,
    host: PathBuf,
    profile: PathBuf,
    worker: PathBuf,
    launcher: PathBuf,
    definition: PathBuf,
    questions: PathBuf,
}
impl Fixture {
    async fn new(mode: &str, shape: &str) -> Self {
        assert!(matches!(mode, "replay" | "no_replay"));
        let temp = tempfile::Builder::new()
            .prefix("acpflow-mixed-cli-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _preserved = temp.keep();
        eprintln!("ACP_MIXED_TASK_ROOT={}", root.display());
        let protected = root.join("protected");
        LaunchProfile::create_directory(&protected).unwrap();
        let launcher = root.join("launcher.exe");
        std::fs::copy(pinned_input("M3_WIN_NORMAL_LAUNCHER"), &launcher).unwrap();
        let peer = root.join("question-peer.py");
        std::fs::copy(pinned_input("M3_MARKED_CONTROLLER_PEER"), &peer).unwrap();
        let worker_dir = root.join("worker-only");
        std::fs::create_dir(&worker_dir).unwrap();
        let worker = worker_dir.join("code-worker.exe");
        std::fs::copy(pinned_input("M3_PLAIN_CODE_WORKER"), &worker).unwrap();
        std::fs::write(root.join("output.schema.json"),serde_json::to_vec(&json!({"type":"object","properties":{"action":{"type":"string"},"choice":{"type":"string"}},"required":["action","choice"],"additionalProperties":false})).unwrap()).unwrap();
        let mut document = json!({"acpflow_version":"1","flow":{"id":"acp_mixed_independent","contract_version":"1","outputs":[{"name":"choice","from":"nodes.compute.output.structured.choice"}]},
            "runtimes":{"peer":{"command":pinned_input("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",peer,mode,root.join("trace.jsonl"),root.join("boots")],"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Choose a synthetic public value."},"output_contract":{"structured":"json_final","schema_ref":"output.schema.json"},"limits":{"timeout":"30s"}},
                {"id":"compute","type":"code","input":{"source":"nodes.worker.output"},"code":"if(input.node_id !== 'worker' || input.envelope_version !== '1' || !input.usage || input.stop_reason !== 'end_turn') throw new Error('missing complete envelope'); return {choice:input.structured.choice};","limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"transform","from":"worker","to":"compute"},{"id":"end","from":"compute","to":"end"}]});
        match shape {
            "normal" => {}
            "error" => {
                document["nodes"][1]["code"] =
                    json!("throw new Error('synthetic permanent failure');");
                document["nodes"][1]["on_failure"] =
                    json!({"default_output":{"structured":{"choice":"fallback"}}});
            }
            "skip" => {
                document["nodes"].as_array_mut().unwrap().insert(0,json!({"id":"ticket","type":"approval","input":{"template":"Synthetic approval controls whether work runs."},"approve_edge":"allow","reject_edge":"deny"}));
                document["edges"] = json!([{"id":"begin","from":"start","to":"ticket"},{"id":"allow","from":"ticket","to":"worker"},{"id":"deny","from":"ticket","to":"end"},{"id":"transform","from":"worker","to":"compute"},{"id":"end","from":"compute","to":"end"}]);
                document["flow"]["outputs"] =
                    json!([{"name":"approved","from":"nodes.ticket.output.structured.approved"}]);
            }
            _ => panic!("unknown fixture shape"),
        }
        let definition = root.join("flow.json");
        std::fs::write(&definition, serde_json::to_vec(&document).unwrap()).unwrap();
        let questions = root.join("questions.json");
        std::fs::write(&questions,serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{"pick":{"non_secret":true,"schema":{"type":"object","properties":{"choice":{"type":"string","enum":["alpha","beta"]}},"required":["choice"]}}}}})).unwrap()).unwrap();
        let db = root.join("engine.db");
        let mut store = Store::open(&db).unwrap();
        store.enable_integration().unwrap();
        store.enable_integration_questions().unwrap();
        drop(store);
        upgrade::guard2(&db, &protected.join("before.db")).unwrap();
        let f = Self {
            host: protected.join("mixed.json"),
            profile: protected.join("profile.json"),
            root,
            db,
            worker,
            launcher,
            definition,
            questions,
        };
        assert!(cli(f.host_args("plain-code-host", &f.host)).await);
        assert!(cli(f.init_args(&f.definition, &f.profile, "--plain-code-host", &f.host)).await);
        f
    }
    fn host_args(&self, kind: &str, out: &Path) -> Vec<OsString> {
        let mut a = vec![
            kind.into(),
            "--db".into(),
            self.db.clone().into_os_string(),
            "--node".into(),
            "worker".into(),
            "--launcher".into(),
            self.launcher.clone().into_os_string(),
            "--out".into(),
            out.as_os_str().to_owned(),
        ];
        if kind == "plain-code-host" {
            a.extend(["--code-worker".into(), self.worker.clone().into_os_string()]);
        }
        a
    }
    fn init_args(&self, def: &Path, profile: &Path, flag: &str, host: &Path) -> Vec<OsString> {
        vec![
            "init".into(),
            "--db".into(),
            self.db.clone().into_os_string(),
            "--profile".into(),
            profile.as_os_str().to_owned(),
            "--definition".into(),
            def.as_os_str().to_owned(),
            "--workspace".into(),
            self.root.clone().into_os_string(),
            "--workflow".into(),
            "acp_mixed_independent".into(),
            "--interaction".into(),
            "general_input".into(),
            "--questions".into(),
            self.questions.clone().into_os_string(),
            flag.into(),
            host.as_os_str().to_owned(),
        ]
    }
    fn store(&self) -> Store {
        Store::open_read_only(&self.db).unwrap()
    }
    fn trace(&self) -> Vec<Value> {
        match std::fs::read_to_string(self.root.join("trace.jsonl")) {
            Ok(s) => s
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => panic!("synthetic trace unavailable"),
        }
    }
    fn events(&self) -> Value {
        serde_json::to_value(self.store().events(None).unwrap()).unwrap()
    }
    fn count(&self, kind: &str) -> usize {
        self.store()
            .events(None)
            .unwrap()
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    fn operation(&self) -> (String, String) {
        let c = rusqlite::Connection::open_with_flags(
            &self.db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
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
    fn no_admission(&self, before: &Value) {
        assert!(self.store().flows().unwrap().is_empty());
        assert_eq!(&self.events(), before);
        assert!(self.trace().is_empty());
    }
    fn closed(&self, op: &str, flow: &str, executed: bool) {
        let s = self.store();
        s.verify_chain().unwrap();
        let launches = s.agent_launches(flow).unwrap();
        assert_eq!(launches.len(), usize::from(executed));
        for l in launches {
            assert!(l.closed && !l.revoked);
            let p = l.purpose.unwrap();
            p.validate().unwrap();
            assert_eq!(p.operation_id, op);
            assert_eq!(p.birth_flow_id, flow);
            assert_eq!(p.root_flow_id, flow);
            assert_eq!(p.physical_node_id, format!("{flow}:worker"));
            assert_eq!(p.controller_epoch, 1);
            assert_eq!(p.attempt, 1);
            let r = l.ready.unwrap().plain().unwrap().clone();
            assert_eq!(r.purpose, p);
            assert_eq!(r.nonce, l.nonce);
        }
        let e = s.events(Some(flow)).unwrap();
        let d: Vec<_> = e
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .collect();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].payload["operation_id"], op);
        drop(existing_driver_lock(&self.db, op));
        drop(existing_driver_lock(&self.db, flow));
        if executed {
            let n = s
                .nodes(flow)
                .unwrap()
                .into_iter()
                .find(|n| n.node_id == "compute")
                .unwrap();
            let l = s.code_ledger(&n.id).unwrap().unwrap();
            assert!(l.episode.is_none() && l.owner.is_none() && l.reserved.is_empty() && l.sealed);
            // B §§3.1/4/5 permit same-attempt physical recomputation.
            l.validate().unwrap();
            assert_eq!(n.attempt, 1);
            assert_eq!(l.limit_ms, 3000);
            assert!(l.episode_count > 0 && l.episode_count <= l.spent_ms);
            assert!(l.episode_count <= l.limit_ms);
            code_b_history(&s, flow, &n.id, n.attempt, l.episode_count);
            assert!(l.spent_ms <= l.limit_ms);
        }
    }
}
// Existing recovery::scan authenticates actual journal/projection transitions;
// this additional finite Oracle binds counts/nonces to this physical attempt.
// Neither event labels nor counts are historical OS-exit authentication.
fn code_b_history(s: &Store, flow: &str, node: &str, attempt: u32, episodes: u64) {
    use std::collections::BTreeSet;
    acpflow::recovery::scan(s).unwrap();
    let events = s.events(Some(flow)).unwrap();
    let prefix = format!("{node}:{attempt}:");
    let mut starts = BTreeSet::new();
    let mut closes = BTreeSet::new();
    let mut owned = BTreeSet::new();
    let mut active: Option<String> = None;
    for e in events
        .iter()
        .filter(|e| e.payload.get("code_control").is_some())
    {
        assert_eq!(e.node_instance_id.as_deref(), Some(node));
        assert!(e.event_id.starts_with(&prefix));
        let change = &e.payload["code_control"]["change"];
        match e.kind.as_str() {
            "CodeEpisodeStarted" => {
                assert!(active.is_none());
                let nonce = change["nonce"].as_str().unwrap().to_owned();
                assert!(starts.insert(nonce.clone()));
                active = Some(nonce);
            }
            "CodeWorkerOwned" => {
                let nonce = change["identity"]["nonce"].as_str().unwrap();
                assert_eq!(active.as_deref(), Some(nonce));
                assert!(owned.insert(nonce.to_owned()));
            }
            "CodeEpisodeClosed" | "CodeEpisodeRecovered" => {
                let nonce = change["nonce"].as_str().unwrap();
                assert_eq!(active.as_deref(), Some(nonce));
                assert!(closes.insert(nonce.to_owned()));
                active = None;
            }
            _ => {} // Actual recovery validates all remaining control changes.
        }
    }
    assert!(active.is_none());
    assert_eq!(starts.len() as u64, episodes);
    assert_eq!(starts, closes);
    assert!(!owned.is_empty());
    assert!(owned.len() as u64 <= episodes);
    assert!(owned.is_subset(&starts));
}
struct Client {
    child: Child,
    writer: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
    frames: Vec<Value>,
    sid: String,
    workflow: String,
    revision: String,
}
impl Client {
    async fn open(f: &Fixture, host: Option<(&str, &Path)>) -> Self {
        let mut c = Command::new(env!("CARGO_BIN_EXE_acpflow-acp"));
        c.args(["serve", "--profile"]).arg(&f.profile);
        if let Some((flag, p)) = host {
            c.arg(flag).arg(p);
        }
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = c.spawn().unwrap();
        let writer = child.stdin.take();
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut x = Self {
            child,
            writer,
            reader,
            frames: Vec::new(),
            sid: String::new(),
            workflow: String::new(),
            revision: String::new(),
        };
        let r=x.rpc(1,"initialize",json!({"protocolVersion":1,"clientCapabilities":{"elicitation":{"form":{}}},"_meta":{META:{"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"interactions":true}}})).await;
        assert!(r.get("error").is_none());
        let cat = r["result"]["_meta"][META]["catalog"].as_array().unwrap();
        assert_eq!(cat.len(), 1);
        x.workflow = cat[0]["workflow"].as_str().unwrap().into();
        x.revision = cat[0]["revision"].as_str().unwrap().into();
        let r = x
            .rpc(2, "session/new", json!({"cwd":f.root,"mcpServers":[]}))
            .await;
        assert!(r.get("error").is_none());
        x.sid = r["result"]["sessionId"].as_str().unwrap().into();
        x
    }
    async fn send(&mut self, frame: Value) {
        let mut b = serde_json::to_vec(&frame).unwrap();
        b.push(b'\n');
        let w = self.writer.as_mut().unwrap();
        w.write_all(&b).await.unwrap();
        w.flush().await.unwrap();
    }
    async fn next(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(WAIT, self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0 && line.len() <= 1024 * 1024);
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        self.frames.push(v.clone());
        v
    }
    async fn response(&mut self, id: i64) -> Value {
        loop {
            let v = self.next().await;
            if v["id"] == id && v.get("method").is_none() {
                return v;
            }
        }
    }
    async fn rpc(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        self.response(id).await
    }
    fn start(&self, key: &str) -> Value {
        json!({"v":1,"action":"start","workflow":self.workflow,"revision":self.revision,"input":{},"idempotencyKey":key})
    }
    async fn prompt(&mut self, id: i64, req: Value) -> Value {
        self.rpc(
            id,
            "session/prompt",
            json!({"sessionId":self.sid,"prompt":[{"type":"text","text":req.to_string()}]}),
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
    async fn form(&mut self) -> Value {
        if let Some(v) = self
            .frames
            .iter()
            .find(|v| v["method"] == "elicitation/create")
        {
            return v.clone();
        }
        loop {
            let v = self.next().await;
            if v["method"] == "elicitation/create" {
                return v;
            }
        }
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
        assert!(status.unwrap().success(), "ACP lifetime close failed");
        for l in tail.lines() {
            let _: Value = serde_json::from_str(l).unwrap();
        }
    }
}
fn prompt_status(v: &Value, status: &str) {
    assert!(v.get("error").is_none());
    assert_eq!(v["result"]["stopReason"], "end_turn");
    assert_eq!(v["result"]["_meta"][META]["operation"]["status"], status);
}
async fn begin_question(f: &Fixture, c: &mut Client, key: &str) -> (Value, String, String) {
    let req = c.start(key);
    prompt_status(&c.prompt(10, req).await, "waiting_human");
    let form = c.form().await;
    let (op, flow) = f.operation();
    assert_eq!(form["params"]["_meta"][META]["operationId"], op);
    assert_eq!(f.count("QuestionRequested"), 1);
    assert_eq!(f.count("CodeInitialized"), 0);
    (form, op, flow)
}
async fn answer_and_continue(f: &Fixture, c: &mut Client, form: &Value, op: &str) {
    c.send(json!({"jsonrpc":"2.0","id":form["id"],"result":{"action":"accept","content":{"choice":"alpha"}}})).await;
    loop {
        let v = c.next().await;
        if let Some(t) = v
            .pointer("/params/update/content/text")
            .and_then(Value::as_str)
            && let Ok(n) = serde_json::from_str::<Value>(t)
            && n["notice"] == "input_recorded"
            && n["kind"] == "question"
        {
            break;
        }
    }
    let check = c.inspect(11, op).await;
    assert_eq!(check["result"]["operation"]["status"], "running");
    assert_eq!(check["result"]["continuationRequired"], true);
    assert_eq!(f.count("QuestionAnswered"), 1);
    assert_eq!(f.count("QuestionConsumed"), 0);
    assert_eq!(f.count("CodeInitialized"), 0);
    assert_eq!(f.count("prompt_dispatch"), 1);
    assert_eq!(
        f.trace()
            .iter()
            .filter(|row| row["kind"] == "prompt_started")
            .count(),
        1
    );
    prompt_status(
        &c.prompt(
            12,
            json!({"v":1,"action":"continue","operationId":op,"controllerEpoch":1}),
        )
        .await,
        "succeeded",
    );
}
fn result(v: &Value, choice: &str) {
    assert_eq!(v["result"]["operation"]["status"], "succeeded");
    assert_eq!(v["result"]["operation"]["controllerPhase"], "detached");
    assert_eq!(
        v["result"]["output"]["structured"],
        json!({"choice":choice})
    );
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "reviewed external fixture; exact owning carrier required"]
async fn independent_code_b_acp_envelope_usage_and_readonly_replay() {
    let f = Fixture::new("no_replay", "normal").await;
    let mut c = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
    let start = c.start("mixed-once");
    prompt_status(&c.prompt(10, start.clone()).await, "succeeded");
    let (op, flow) = f.operation();
    result(&c.inspect(11, &op).await, "none");
    f.closed(&op, &flow, true);
    let s = f.store();
    let flow_record = s.flow(&flow).unwrap();
    let frozen = serde_json::to_value(&flow_record.definition).unwrap();
    assert_eq!(
        frozen["integration_worker"]["mode"],
        "windows_plain_code_v1"
    );
    assert!(
        frozen["integration_worker"]["asset"]["sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    let node = s
        .nodes(&flow)
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "compute")
        .unwrap();
    let frozen_input: Value = serde_json::from_str(node.input_snapshot.as_ref().unwrap()).unwrap();
    assert_eq!(frozen_input["input"]["node_id"], "worker");
    let agent = s
        .nodes(&flow)
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "worker")
        .unwrap();
    let envelope: Value = serde_json::from_str(agent.raw_output_envelope().unwrap()).unwrap();
    assert_eq!(frozen_input["input"], envelope);
    let usage = s.metering_view(&flow).unwrap().flow_totals;
    assert_eq!(usage.turns, 1);
    assert_eq!(usage.input_tokens.known_sum, 5);
    assert_eq!(usage.output_tokens.known_sum, 7);
    assert!(usage.input_tokens.complete && usage.output_tokens.complete);
    drop(s);
    let frozen_before_replay = serde_json::to_value(&flow_record.definition).unwrap();
    let ledger_before_replay =
        serde_json::to_value(f.store().code_ledger(&node.id).unwrap()).unwrap();
    let input_before_replay = node.input_snapshot.clone();
    let events = f.events();
    let trace = f.trace();
    prompt_status(&c.prompt(12, start).await, "succeeded");
    result(&c.inspect(13, &op).await, "none");
    assert_eq!(f.events(), events);
    assert_eq!(f.trace(), trace);
    assert_eq!(f.count("CodeInitialized"), 1);
    let after = f.store();
    acpflow::recovery::scan(&after).unwrap();
    assert_eq!(
        serde_json::to_value(&after.flow(&flow).unwrap().definition).unwrap(),
        frozen_before_replay
    );
    assert_eq!(
        serde_json::to_value(after.code_ledger(&node.id).unwrap()).unwrap(),
        ledger_before_replay
    );
    assert_eq!(
        after.node(&node.id).unwrap().input_snapshot,
        input_before_replay
    );
    assert_eq!(after.node(&node.id).unwrap().attempt, node.attempt);
    drop(after);
    f.closed(&op, &flow, true);
    c.close().await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "reviewed external fixture; exact owning carrier required"]
async fn independent_plain_code_acp_explicit_continue_skip_and_failure_semantics() {
    let f = Fixture::new("replay", "normal").await;
    let mut c = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
    let (form, op, flow) = begin_question(&f, &mut c, "mixed-question").await;
    answer_and_continue(&f, &mut c, &form, &op).await;
    result(&c.inspect(13, &op).await, "alpha");
    f.closed(&op, &flow, true);
    let u = f.store().metering_view(&flow).unwrap().flow_totals;
    assert_eq!(u.turns, 2);
    assert_eq!(u.input_tokens.known_sum, 7);
    assert_eq!(u.output_tokens.known_sum, 10);
    c.close().await;
    let f = Fixture::new("no_replay", "error").await;
    let mut c = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
    let start = c.start("permanent-default");
    prompt_status(&c.prompt(10, start).await, "succeeded");
    let (op, flow) = f.operation();
    result(&c.inspect(11, &op).await, "fallback");
    f.closed(&op, &flow, true);
    let s = f.store();
    let node = s
        .nodes(&flow)
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == "compute")
        .unwrap();
    let original =
        acpflow::envelope::RawEnvelope::parse(node.raw_output_envelope().unwrap().to_owned())
            .unwrap();
    let ledger_before = s.code_ledger(&node.id).unwrap();
    let resolution = s.failure_resolution(&node.id).unwrap().unwrap();
    assert_eq!(resolution.node_instance_id, node.id);
    assert_eq!(resolution.attempt, node.attempt);
    assert_eq!(resolution.action, "default_output");
    assert_eq!(original.original_hash(), resolution.original_output_hash);
    let effective =
        acpflow::envelope::RawEnvelope::parse(resolution.effective_envelope.unwrap()).unwrap();
    assert_eq!(Some(effective.original_hash()), resolution.effective_hash);
    let e = effective.parsed();
    assert_eq!(e.stop_reason, acpflow::envelope::StopReason::CodeError);
    assert_eq!(e.error_class, Some(acpflow::state::ErrorClass::Permanent));
    assert_eq!(e.structured_provenance.as_deref(), Some("degraded"));
    acpflow::recovery::scan(&s).unwrap();
    let after = s.node(&node.id).unwrap();
    assert!(after.raw_output_envelope() == Some(original.original_json()));
    assert_eq!(s.code_ledger(&node.id).unwrap(), ledger_before);
    drop(s);
    c.close().await;
    let f = Fixture::new("replay", "skip").await;
    let mut c = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
    let start = c.start("bypass");
    prompt_status(&c.prompt(10, start).await, "waiting_human");
    let (op, flow) = f.operation();
    let view = c.inspect(11, &op).await;
    assert_eq!(view["result"]["operation"]["status"], "waiting_human");
    let requests = f.store().pending_approvals(Some(&flow)).unwrap();
    assert_eq!(requests.len(), 1);
    let p = &requests[0];
    assert_eq!(p.kind, "approval");
    let req = json!({"v":1,"action":"decide","operationId":op,"controllerEpoch":1,"requestId":p.request_id,"generation":p.generation,"decision":"reject"});
    let r = c
        .rpc(
            12,
            "_acpflow/decision",
            json!({"sessionId":c.sid,"request":req}),
        )
        .await;
    assert!(r.get("error").is_none());
    assert_eq!(f.count("CodeInitialized"), 0);
    prompt_status(
        &c.prompt(
            13,
            json!({"v":1,"action":"continue","operationId":op,"controllerEpoch":1}),
        )
        .await,
        "succeeded",
    );
    let view = c.inspect(14, &op).await;
    assert_eq!(
        view["result"]["output"]["structured"],
        json!({"approved":false})
    );
    assert_eq!(f.count("CodeInitialized"), 0);
    assert!(f.trace().is_empty());
    f.closed(&op, &flow, false);
    c.close().await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "reviewed external fixture; exact owning carrier required"]
async fn independent_plain_code_acp_configuration_and_legacy_refuse_before_start() {
    let f = Fixture::new("replay", "normal").await;
    let before = f.events();
    for absent in [false, true] {
        let saved = f.worker.with_extension("saved");
        std::fs::rename(&f.worker, &saved).unwrap();
        if !absent {
            std::fs::write(&f.worker, b"not the pinned executable").unwrap();
        }
        let mut c = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
        let start = c.start("wrong-or-missing-worker");
        assert!(c.prompt(10, start).await.get("error").is_some());
        c.close().await;
        if !absent {
            std::fs::remove_file(&f.worker).unwrap();
        }
        std::fs::rename(saved, &f.worker).unwrap();
        f.no_admission(&before);
    }
    for flag in [None, Some("--plain-agent-host")] {
        if flag.is_some() {
            let args = vec![
                "serve".into(),
                "--profile".into(),
                f.profile.clone().into_os_string(),
                flag.unwrap().into(),
                f.host.clone().into_os_string(),
            ];
            assert!(!cli(args).await);
        } else {
            let mut c = Client::open(&f, None).await;
            let start = c.start("without-cap");
            assert!(c.prompt(10, start).await.get("error").is_some());
            c.close().await;
        }
        f.no_admission(&before);
    }
    let wrong = f.root.join("protected/wrong-mode.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&f.host).unwrap()).unwrap();
    v["mode"] = json!("unknown_mode");
    std::fs::write(&wrong, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(
        !cli(vec![
            "serve".into(),
            "--profile".into(),
            f.profile.clone().into_os_string(),
            "--plain-code-host".into(),
            wrong.into_os_string()
        ])
        .await
    );
    f.no_admission(&before);
    let old = f.root.join("protected/old-host.json");
    assert!(cli(f.host_args("plain-host", &old)).await);
    assert!(
        !cli(f.init_args(
            &f.definition,
            &f.root.join("protected/legacy-profile.json"),
            "--plain-agent-host",
            &old
        ))
        .await
    );
    f.no_admission(&before);
    let mut graph: Value = serde_json::from_slice(&std::fs::read(&f.definition).unwrap()).unwrap();
    graph["nodes"].as_array_mut().unwrap().insert(0, json!({"id":"entry_ticket","type":"approval","input":{"template":"Synthetic topology branch"},"approve_edge":"through-agent","reject_edge":"bypass-agent"}));
    graph["edges"] = json!([
        {"id":"begin","from":"start","to":"entry_ticket"},
        {"id":"through-agent","from":"entry_ticket","to":"worker"},
        {"id":"bypass-agent","from":"entry_ticket","to":"compute"},
        {"id":"transform","from":"worker","to":"compute"},
        {"id":"end","from":"compute","to":"end"}]);
    let bad = f.root.join("bad-dominance.json");
    std::fs::write(&bad, serde_json::to_vec(&graph).unwrap()).unwrap();
    // Ordinary Code references require an ancestor, not a dominator. This is
    // a lawful base definition whose mixed-mode dominance must be rejected.
    acpflow::definition::LoadedDefinition::load(&bad).unwrap();
    assert!(
        !cli(f.init_args(
            &bad,
            &f.root.join("protected/bad-profile.json"),
            "--plain-code-host",
            &f.host
        ))
        .await
    );
    f.no_admission(&before);
    old_normal_refusal_and_none_bytes(&f, &old).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "reviewed external fixture; exact owning carrier required"]
async fn independent_plain_code_acp_actual_worker_pins_and_missing_historical_replay() {
    let f = Fixture::new("replay", "normal").await;
    let mut c = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
    let (form, op, flow) = begin_question(&f, &mut c, "pinned-history").await;
    assert_eq!(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&f.worker)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(32)
    );
    assert_eq!(
        std::fs::remove_file(&f.worker)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(32)
    );
    let moved = f.root.join("replaced-worker-tree");
    assert_eq!(
        std::fs::rename(f.worker.parent().unwrap(), &moved)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(32)
    );
    let events = f.events();
    assert_eq!(f.count("CodeInitialized"), 0);
    assert_eq!(f.events(), events);
    answer_and_continue(&f, &mut c, &form, &op).await;
    result(&c.inspect(13, &op).await, "alpha");
    f.closed(&op, &flow, true);
    c.close().await;
    std::fs::rename(f.worker.parent().unwrap(), &moved).unwrap();
    std::fs::rename(&moved, f.worker.parent().unwrap()).unwrap();
    let mut w = std::fs::OpenOptions::new()
        .write(true)
        .open(&f.worker)
        .unwrap();
    use std::io::Write;
    w.write_all(b"invalid old image").unwrap();
    drop(w);
    std::fs::remove_file(&f.worker).unwrap();
    let events = f.events();
    let trace = f.trace();
    let mut replay = Client::open(&f, Some(("--plain-code-host", &f.host))).await;
    let req = replay.start("pinned-history");
    prompt_status(&replay.prompt(10, req).await, "succeeded");
    result(&replay.inspect(11, &op).await, "alpha");
    assert_eq!(f.events(), events);
    assert_eq!(f.trace(), trace);
    replay.close().await;
}

// Logical row/schema digest only; no physical DB/WAL-byte immutability claim.
// Raw cells are never printed or returned in a failing assertion.
fn logical_database_digest(path: &Path) -> String {
    use rusqlite::types::ValueRef;
    use sha2::{Digest, Sha256};
    let connection =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    connection.execute_batch("BEGIN").unwrap();
    let mut schema = connection
        .prepare("SELECT name,coalesce(sql,'') FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap();
    let tables = schema
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let mut digest = Sha256::new();
    for pragma in ["PRAGMA user_version", "PRAGMA application_id"] {
        let value: i64 = connection.query_row(pragma, [], |row| row.get(0)).unwrap();
        digest.update(value.to_le_bytes());
    }
    let mut ddl_query = connection.prepare("SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema ORDER BY type,name,tbl_name").unwrap();
    let ddl_rows = ddl_query
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .unwrap();
    for row in ddl_rows {
        let (kind, name, table, sql) = row.unwrap();
        for text in [kind, name, table, sql] {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text.as_bytes());
        }
    }
    for (table, ddl) in tables {
        digest.update((table.len() as u64).to_le_bytes());
        digest.update(table.as_bytes());
        digest.update((ddl.len() as u64).to_le_bytes());
        digest.update(ddl.as_bytes());
        let escaped = table.replace('"', "\"\"");
        let mut query = connection
            .prepare(&format!("SELECT * FROM \"{escaped}\""))
            .unwrap();
        let columns = query.column_count();
        let mut cursor = query.query([]).unwrap();
        let mut rows = Vec::<Vec<u8>>::new();
        while let Some(row) = cursor.next().unwrap() {
            let mut bytes = Vec::new();
            for index in 0..columns {
                let (tag, value) = match row.get_ref(index).unwrap() {
                    ValueRef::Null => (0, Vec::new()),
                    ValueRef::Integer(value) => (1, value.to_le_bytes().to_vec()),
                    ValueRef::Real(value) => (2, value.to_bits().to_le_bytes().to_vec()),
                    ValueRef::Text(value) => (3, value.to_vec()),
                    ValueRef::Blob(value) => (4, value.to_vec()),
                };
                bytes.push(tag);
                bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
                bytes.extend_from_slice(&value);
            }
            rows.push(bytes);
        }
        rows.sort();
        for row in rows {
            digest.update((row.len() as u64).to_le_bytes());
            digest.update(row);
        }
    }
    connection.execute_batch("ROLLBACK").unwrap();
    format!("{:x}", digest.finalize())
}
// Exact existing Store namespace, without a maintenance writer or creation.
// Rust canonicalize (including the Windows extended prefix) matches Store.path;
// dunce canonicalize would hash a different namespace and cannot prove vacancy.
fn existing_driver_lock(database: &Path, id: &str) -> std::fs::File {
    let canonical = std::fs::canonicalize(database).unwrap();
    let lock = canonical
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
        .open(lock)
        .unwrap();
    fs2::FileExt::try_lock_exclusive(&file).unwrap();
    file
}
async fn old_normal_refusal_and_none_bytes(f: &Fixture, old_host: &Path) {
    use sha2::{Digest, Sha256};
    let binary = pinned_input("M3_OLD_NORMAL_ACP");
    let bytes = std::fs::read(&binary).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "d4514443b12b5f932adf04dd3aee17ae17127ea0b3bada55a15d65288e801fab"
    );
    // Actual retained old executable creates its own lawful None catalog. Its
    // old-format host and flags are valid, not an unknown-new-option rejection.
    let mut definition: Value =
        serde_json::from_slice(&std::fs::read(&f.definition).unwrap()).unwrap();
    definition["nodes"]
        .as_array_mut()
        .unwrap()
        .retain(|n| n["id"] != "compute");
    definition["flow"]["outputs"] =
        json!([{"name":"choice","from":"nodes.worker.output.structured.choice"}]);
    definition["edges"] = json!([{"id":"begin","from":"start","to":"worker"},{"id":"end","from":"worker","to":"end"}]);
    let old_definition = f.root.join("old-none-flow.json");
    std::fs::write(&old_definition, serde_json::to_vec(&definition).unwrap()).unwrap();
    let profile = f.root.join("protected/old-produced-profile.json");
    assert!(
        cli_at(
            &binary,
            f.init_args(&old_definition, &profile, "--plain-agent-host", old_host)
        )
        .await,
        "retained old executable failed compatible setup"
    );
    let before = logical_database_digest(&f.db);
    let opened = LaunchProfile::open(&profile).unwrap();
    let c =
        rusqlite::Connection::open_with_flags(&f.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let raw: String = c
        .query_row(
            "SELECT bundle FROM integration_catalog WHERE workflow_id=?1 AND revision=?2",
            rusqlite::params![opened.catalog()[0].workflow, opened.catalog()[0].revision],
            |r| r.get(0),
        )
        .unwrap();
    let raw: Value = serde_json::from_str(&raw).unwrap();
    assert!(raw["definition"].get("integration_worker").is_none());
    let frozen: acpflow::definition::FrozenDefinition =
        serde_json::from_value(raw["definition"].clone()).unwrap();
    assert!(frozen.integration_worker.is_none());
    assert_eq!(
        acpflow::event::canonical_encode(&frozen).unwrap(),
        acpflow::event::canonical_encode(&raw["definition"]).unwrap(),
        "old None canonical bytes changed"
    );
    assert_eq!(logical_database_digest(&f.db), before);
    drop(c);
    drop(opened);
    // Mixed profile references genuinely new frozen metadata, but host/flags
    // are old valid v1. Old profile validation must reject before session,
    // business or cleanup writes; no new flag is sent to the old process.
    assert!(
        !cli_at(
            &binary,
            vec![
                "serve".into(),
                "--profile".into(),
                f.profile.clone().into_os_string(),
                "--plain-agent-host".into(),
                old_host.as_os_str().to_owned()
            ]
        )
        .await
    );
    assert_eq!(
        logical_database_digest(&f.db),
        before,
        "retained old executable wrote logical database state"
    );
    assert!(f.store().flows().unwrap().is_empty());
    assert!(f.trace().is_empty());
}
