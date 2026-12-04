#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        conversation::{ConversationHistory, RetentionPolicy},
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
        request::Request,
        wire::Disconnect,
    },
    state::FlowStatus,
};
use rusqlite::{Connection, types::ValueRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{
    AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf,
};

const NS: &str = "acpflow/integration";
const PEER: &str = r#"import sys,json
sid='independent-runtime-session'
prompt=None
form=None
serial=0
def emit(v):
 print(json.dumps(v,separators=(',',':')),flush=True)
def reply(i,v): emit({'jsonrpc':'2.0','id':i,'result':v})
schema={'type':'object','properties':{'layout':{'type':'string','enum':['choice-a','choice-b']}},'required':['layout']}
for line in sys.stdin:
 m=json.loads(line)
 method=m.get('method')
 if method=='initialize': reply(m['id'],{'protocolVersion':1,'agentCapabilities':{},'_meta':{'acpflow/integration':{'v':1,'questionReplay':True}}})
 elif method=='session/new': reply(m['id'],{'sessionId':sid})
 elif method=='session/resume': reply(m['id'],{})
 elif method=='session/prompt':
  prompt=m['id'];serial+=1;form='independent-question-'+str(serial)
  emit({'jsonrpc':'2.0','id':form,'method':'elicitation/create','params':{'mode':'form','sessionId':sid,'message':'Independent form source','requestedSchema':schema,'_meta':{'acpflow/integration':{'v':1,'questionId':'format_choice','logicalId':'same-logical-question'}}}})
 elif method=='session/cancel':
  if prompt is not None: reply(prompt,{'stopReason':'cancelled','usage':{'inputTokens':1,'outputTokens':2,'totalTokens':3}});prompt=None
 elif method is None and m.get('id')==form:
  result=m.get('result',{})
  if result.get('_meta',{}).get('acpflow/integration',{}).get('pending'): continue
  if prompt is not None:
   emit({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':sid,'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'Independent runtime completed'}}}})
   reply(prompt,{'stopReason':'end_turn','usage':{'inputTokens':4,'outputTokens':5,'totalTokens':9}});prompt=None
"#;
fn form_schema() -> Value {
    json!({"type":"object","properties":{"layout":{"type":"string","enum":["choice-a","choice-b"]}},"required":["layout"]})
}
fn parse(value: Value) -> Request {
    Request::parse(serde_json::to_vec(&value).unwrap().as_slice()).unwrap()
}
fn worker() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))
}
struct Fixture {
    db: PathBuf,
    profile: PathBuf,
    definition: PathBuf,
    root: PathBuf,
    revision: String,
    _temp: tempfile::TempDir,
}
impl Fixture {
    fn new(kind: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let private = root.join("private");
        LaunchProfile::create_directory(&private).unwrap();
        let db = root.join("state.db");
        let profile = private.join("owner.json");
        let definition = root.join("workflow.json");
        let code = |id: &str, body: &str| json!({"id":id,"type":"code","input":{"source":"flow.input"},"code":body,"limits":{"timeout_ms":10000}});
        let mut flow = json!({"acpflow_version":"1","flow":{"id":"independent-native-load","contract_version":"1","outputs":[{"name":"blob","from":"nodes.work.output.structured.blob"}]},"runtimes":{},"nodes":[code("work","return {blob: input.blob || 'small'};")],"edges":[{"id":"s","from":"start","to":"work"},{"id":"e","from":"work","to":"end"}]});
        if kind == "oversize" {
            flow["nodes"][0]["code"] = json!("return {blob: 'x'.repeat(1048400)};");
        }
        if kind == "approval" || kind == "question" {
            flow["flow"]["outputs"] =
                json!([{"name":"ok","from":"nodes.accepted.output.structured.ok"}]);
            flow["nodes"] = json!([code("work","return {ok:true};"),{"id":"review","type":"approval","title":"Independent review","input":{"template":"Review current business result"},"approve_edge":"yes","reject_edge":"no"},code("accepted","return {ok:true};"),code("rejected","return {ok:false};")]);
            flow["edges"] = json!([{"id":"s","from":"start","to":"work"},{"id":"ask","from":"work","to":"review"},{"id":"yes","from":"review","to":"accepted"},{"id":"no","from":"review","to":"rejected"},{"id":"ae","from":"accepted","to":"end"},{"id":"re","from":"rejected","to":"end"}]);
            if kind == "question" {
                let script = root.join("runtime.py");
                std::fs::write(&script, PEER).unwrap();
                let python = std::env::var_os("ACP_TEST_PYTHON").unwrap_or_else(|| "python".into());
                let probe = std::process::Command::new(python)
                    .args(["-c", "import sys;print(sys.executable)"])
                    .output()
                    .unwrap();
                assert!(probe.status.success());
                let python = String::from_utf8(probe.stdout).unwrap().trim().to_owned();
                flow["runtimes"] = json!({"probe":{"command":python,"args":["-u",script]}});
                flow["nodes"][0] = json!({"id":"work","type":"agent","runtime":"probe","input":{"template":"Independent non-secret question"},"output_contract":{"structured":"none"}});
            }
        }
        std::fs::write(&definition, serde_json::to_vec(&flow).unwrap()).unwrap();
        let loaded = LoadedDefinition::load(&definition).unwrap();
        let registrations = [Registration {
            id: "workflow",
            definition: &loaded,
            workspace: &root,
        }];
        let catalog = if kind == "question" {
            let policy=QuestionPolicy::parse(serde_json::to_vec(&json!({"v":1,"nodes":{"work":{"format_choice":{"non_secret":true,"schema":form_schema()}}}})).unwrap().as_slice()).unwrap();
            LaunchProfile::provision_interactive(
                &profile,
                &db,
                &registrations,
                &policy,
                Some(worker()),
            )
            .unwrap()
        } else if kind == "approval" {
            LaunchProfile::provision_approvals(&profile, &db, &registrations, Some(worker()))
                .unwrap()
        } else {
            LaunchProfile::provision(&profile, &db, &registrations, Some(worker())).unwrap()
        };
        Self {
            db,
            profile,
            definition,
            root,
            revision: catalog[0].revision.clone(),
            _temp: temp,
        }
    }
    fn open(&self) -> LaunchProfile {
        LaunchProfile::open(&self.profile).unwrap()
    }
    fn start(&self, key: &str, input: Value) -> Value {
        json!({"v":1,"action":"start","workflow":"workflow","revision":self.revision,"input":input,"idempotencyKey":key})
    }
    fn history(&self, id: &str) -> ConversationHistory {
        let p = self.open();
        let (api, caller) = p.connect().unwrap();
        let context = api.load_conversation(&caller, id).unwrap();
        api.conversation_history(&caller, &context).unwrap()
    }
    async fn seed(&self, policy: Option<RetentionPolicy>, legacy: bool, input: Value) -> String {
        let p = self.open();
        let (mut api, caller) = p.connect().unwrap();
        let context = match policy {
            Some(p) => api.new_conversation_with_retention(&caller, p).unwrap(),
            None => api.new_conversation(&caller).unwrap(),
        };
        let request = parse(self.start("seed", input));
        let mut receipt = if legacy {
            api.start(&caller, &request).unwrap()
        } else {
            api.start_in_conversation(&caller, &context, &request)
                .unwrap()
        };
        let mut controller = receipt.controller.take().unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(45),
            controller.drive(Arc::new(|_| Ok(())), Some(worker())),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            outcome.status,
            FlowStatus::Succeeded,
            "the real source workflow must succeed before transport qualification"
        );
        context.id().to_owned()
    }
}
#[derive(Clone)]
struct Frame {
    raw: Vec<u8>,
    value: Value,
}
struct Peer {
    writer: WriteHalf<DuplexStream>,
    reader: BufReader<ReadHalf<DuplexStream>>,
    task: tokio::task::JoinHandle<Disconnect>,
    frames: Vec<Frame>,
    next: u64,
}
impl Peer {
    fn new(profile: LaunchProfile) -> Self {
        Self::gated(profile, None)
    }
    fn gated(profile: LaunchProfile, gate: Option<Arc<Gate>>) -> Self {
        let (client, server) = tokio::io::duplex(4096);
        let (read, write) = tokio::io::split(client);
        let (sr, sw) = tokio::io::split(server);
        let task = tokio::spawn(async move {
            acp::serve(
                profile,
                sr,
                GatedWrite {
                    inner: sw,
                    gate,
                    line: Vec::new(),
                    canonical: false,
                },
            )
            .await
        });
        Self {
            writer: write,
            reader: BufReader::new(read),
            task,
            frames: Vec::new(),
            next: 1,
        }
    }
    async fn send(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next;
        self.next += 1;
        self.writer
            .write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
        id
    }
    async fn next_frame(&mut self) -> Frame {
        let mut line = String::new();
        let count = tokio::time::timeout(Duration::from_secs(45), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(count, 0, "ACP transport closed before an explicit response");
        let frame = Frame {
            raw: line.as_bytes().to_vec(),
            value: serde_json::from_str(&line).unwrap(),
        };
        self.frames.push(frame.clone());
        frame
    }
    async fn response(&mut self, id: u64) -> Value {
        loop {
            let frame = self.next_frame().await;
            if frame.value["id"] == id
                && (frame.value.get("result").is_some() || frame.value.get("error").is_some())
            {
                return frame.value;
            }
        }
    }
    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        self.response(id).await
    }
    async fn initialize(&mut self, forms: bool) {
        let capabilities = if forms {
            json!({"elicitation":{"form":{}}})
        } else {
            json!({})
        };
        let result=self.rpc("initialize",json!({"protocolVersion":1,"clientCapabilities":capabilities,"_meta":{NS:{"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"interactions":forms}}})).await;
        assert!(result.get("result").is_some());
        assert_eq!(result["result"]["agentCapabilities"]["loadSession"], true);
        assert_eq!(result["result"]["_meta"][NS]["activeRecovery"], false);
    }
    async fn session(&mut self) -> String {
        self.rpc("session/new", json!({"cwd":"/ignored","mcpServers":[]}))
            .await["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn prompt(&mut self, sid: &str, command: Value) -> Value {
        self.rpc(
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":command.to_string()}]}),
        )
        .await
    }
    async fn load(&mut self, sid: &str) -> (Value, Vec<Frame>) {
        let first = self.frames.len();
        let result = self
            .rpc(
                "session/load",
                json!({"sessionId":sid,"cwd":"/ignored","mcpServers":[]}),
            )
            .await;
        (result, self.frames[first..].to_vec())
    }
    async fn reply(&mut self, id: Value, result: Value) {
        self.writer
            .write_all(format!("{}\n", json!({"jsonrpc":"2.0","id":id,"result":result})).as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
    }
    async fn until(&mut self, predicate: impl Fn(&Value) -> bool) -> Value {
        loop {
            let frame = self.next_frame().await;
            if predicate(&frame.value) {
                return frame.value;
            }
        }
    }
    async fn close(mut self) {
        self.writer.shutdown().await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(40), self.task)
                .await
                .unwrap()
                .unwrap(),
            Disconnect::Eof
        );
    }
}
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(object) => {
            let sorted = object.iter().collect::<BTreeMap<_, _>>();
            format!(
                "{{{}}}",
                sorted
                    .into_iter()
                    .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(v)))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        other => serde_json::to_string(other).unwrap(),
    }
}
fn expected(history: &ConversationHistory) -> Vec<Vec<u8>> {
    history
        .items
        .iter()
        .map(|item| {
            format!(
                "{}\n",
                canonical(
                    &json!({"jsonrpc":"2.0","method":"session/update","params":item.notification})
                )
            )
            .into_bytes()
        })
        .collect()
}
fn canon(frames: &[Frame]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter(|f| f.value["method"] == "session/update")
        .map(|f| f.raw.clone())
        .collect()
}
fn view(frame: &Value) -> &Value {
    &frame["params"]["_meta"][NS]
}
fn snapshot(db: &Path) -> String {
    let db = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut data = BTreeMap::new();
    let mut names=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'integration_sessions' ORDER BY name").unwrap();
    let names = names
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    for name in names {
        let mut q = db
            .prepare(&format!(
                "SELECT * FROM \"{}\" ORDER BY rowid",
                name.replace('"', "\"\"")
            ))
            .unwrap();
        let n = q.column_count();
        let values = q
            .query_map([], |r| {
                Ok((0..n)
                    .map(|i| match r.get_ref(i).unwrap() {
                        ValueRef::Null => json!(["null"]),
                        ValueRef::Integer(v) => json!(["int", v]),
                        ValueRef::Real(v) => json!(["real", v.to_bits().to_string()]),
                        ValueRef::Text(v) => {
                            json!(["text", String::from_utf8(v.to_vec()).unwrap()])
                        }
                        ValueRef::Blob(v) => json!(["blob", v]),
                    })
                    .collect::<Vec<_>>())
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        data.insert(name, values);
    }
    format!("{:x}", Sha256::digest(serde_json::to_vec(&data).unwrap()))
}
fn assert_loaded(reply: &Value, frames: &[Frame], history: &ConversationHistory) {
    assert!(
        reply.get("result").is_some(),
        "load must complete explicitly"
    );
    assert_eq!(reply["result"]["_meta"][NS]["readOnly"], true);
    assert_eq!(canon(frames), expected(history));
    let view_pos = frames
        .iter()
        .position(|f| f.value["method"] == "_acpflow/view")
        .unwrap();
    let response_pos = frames
        .iter()
        .position(|f| f.value.get("result").is_some())
        .unwrap();
    assert!(view_pos < response_pos);
    assert_eq!(
        frames[..view_pos]
            .iter()
            .filter(|f| f.value["method"] == "session/update")
            .count(),
        history.items.len()
    );
    assert_eq!(
        view(&frames[view_pos].value)["sourceWatermark"],
        history.source_watermark
    );
    assert_eq!(view(&frames[view_pos].value)["readOnly"], true);
}

struct Gate {
    mode: AtomicU8,
    entered: tokio::sync::Notify,
    waker: Mutex<Option<Waker>>,
}
impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            mode: AtomicU8::new(0),
            entered: tokio::sync::Notify::new(),
            waker: Mutex::new(None),
        })
    }
    fn arm(&self, fail: bool) {
        self.mode.store(if fail { 2 } else { 1 }, Ordering::Release);
    }
    fn release(&self) {
        self.mode.store(0, Ordering::Release);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}
struct GatedWrite<W> {
    inner: W,
    gate: Option<Arc<Gate>>,
    line: Vec<u8>,
    canonical: bool,
}
impl<W: AsyncWrite + Unpin> AsyncWrite for GatedWrite<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, bytes) {
            Poll::Ready(Ok(n)) => {
                for b in &bytes[..n] {
                    self.line.push(*b);
                    if *b == b'\n' {
                        self.canonical = serde_json::from_slice::<Value>(&self.line)
                            .ok()
                            .is_some_and(|v| v["method"] == "session/update");
                        self.line.clear();
                    }
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.canonical
            && let Some(gate) = &self.gate
        {
            match gate.mode.load(Ordering::Acquire) {
                1 => {
                    *gate.waker.lock().unwrap() = Some(cx.waker().clone());
                    gate.entered.notify_one();
                    return Poll::Pending;
                }
                2 => {
                    gate.entered.notify_one();
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
                _ => {}
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn operation(reply: &Value) -> &Value {
    &reply["result"]["_meta"][NS]["operation"]
}
fn continuation(op: &Value) -> Value {
    json!({"v":1,"action":"continue","operationId":op["operationId"],"controllerEpoch":op["controllerEpoch"]})
}
fn decision(sid: &str, op: &Value, request: &Value) -> Value {
    json!({"sessionId":sid,"request":{"v":1,"action":"decide","operationId":op["operationId"],"controllerEpoch":op["controllerEpoch"],"requestId":request["requestId"],"generation":request["generation"],"decision":"approve","comment":"independent-comment-not-canonical"}})
}
async fn pending(peer: &mut Peer, sid: &str, op: &Value) -> Value {
    peer.rpc(
        "_acpflow/operation",
        json!({"v":1,"sessionId":sid,"operationId":op["operationId"]}),
    )
    .await["result"]
        .clone()
}

#[tokio::test]
async fn independent_actual_question_approval_canonical_live_equals_every_loaded_byte() {
    let f = Fixture::new("question");
    let mut owner = Peer::new(f.open());
    owner.initialize(true).await;
    let sid = owner.session().await;
    let initial = owner
        .prompt(&sid, f.start("native-question", json!({"number":3})))
        .await;
    let op = operation(&initial).clone();
    assert_eq!(op["status"], "waiting_human");
    let offered = if let Some(frame) = owner
        .frames
        .iter()
        .find(|f| f.value["method"] == "elicitation/create")
    {
        frame.value.clone()
    } else {
        owner.until(|v| v["method"] == "elicitation/create").await
    };
    let mut observer = Peer::new(f.open());
    observer.initialize(true).await;
    let first_history = f.history(&sid);
    let before = snapshot(&f.db);
    let (loaded, frames) = observer.load(&sid).await;
    assert_loaded(&loaded, &frames, &first_history);
    let current = frames
        .iter()
        .find(|v| v.value["method"] == "_acpflow/view")
        .unwrap();
    let q = view(&current.value)["snapshot"]["questions"][0].clone();
    assert_eq!(q["status"], "pending");
    let answer = json!({"sessionId":sid,"request":{"v":1,"action":"answer_question","operationId":op["operationId"],"controllerEpoch":op["controllerEpoch"],"requestId":q["requestId"],"generation":q["generation"],"outcome":"accept","data":{"layout":"choice-a"}}});
    assert_eq!(
        observer.rpc("_acpflow/answer", answer).await["error"]["code"],
        -32014
    );
    assert_eq!(
        observer.prompt(&sid, continuation(&op)).await["error"]["code"],
        -32014
    );
    observer
        .reply(
            offered["id"].clone(),
            json!({"action":"accept","content":{"layout":"choice-b"}}),
        )
        .await;
    observer
        .writer
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":sid}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    observer.writer.flush().await.unwrap();
    assert_eq!(
        pending(&mut observer, &sid, &op).await["operation"]["status"],
        "waiting_human"
    );
    assert_eq!(snapshot(&f.db), before);
    owner
        .reply(
            offered["id"].clone(),
            json!({"action":"accept","content":{"layout":"choice-a"}}),
        )
        .await;
    owner
        .until(|v| {
            v["method"] == "_acpflow/view"
                && view(v)["snapshot"]["operation"]["status"] == "running"
        })
        .await;
    let approval = owner.prompt(&sid, continuation(&op)).await;
    assert_eq!(operation(&approval)["status"], "waiting_human");
    let approval_view = pending(&mut owner, &sid, &op).await;
    let request = approval_view["approvals"][0].clone();
    assert_eq!(request["kind"], "approval");
    assert!(
        owner
            .rpc("_acpflow/decision", decision(&sid, &op, &request))
            .await
            .get("result")
            .is_some()
    );
    let final_response = owner.prompt(&sid, continuation(&op)).await;
    assert_eq!(operation(&final_response)["status"], "succeeded");
    let history = f.history(&sid);
    assert!(history.complete);
    assert_eq!(canon(&owner.frames), expected(&history));
    let mut identities = BTreeSet::new();
    let mut accepted = 0;
    let mut questions = 0;
    let mut approvals = 0;
    let source = Connection::open(&f.db).unwrap();
    for item in &history.items {
        let kind: String = source
            .query_row(
                "SELECT kind FROM event_log WHERE event_id=?1 AND seq=?2",
                rusqlite::params![item.event_id, item.seq.parse::<i64>().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        let meta = &item.notification["update"]["_meta"][NS];
        assert_eq!(meta["conversationId"], sid);
        assert_eq!(meta["eventId"], item.event_id);
        assert_eq!(meta["seq"], item.seq);
        assert_eq!(meta["ordinal"], 0);
        assert!(identities.insert((item.event_id.clone(), item.seq.clone(), item.ordinal)));
        if kind == "IntegrationContinueAccepted" {
            accepted += 1;
        }
        if kind == "QuestionRequested" || kind == "QuestionAnswered" {
            questions += 1;
        }
        if kind == "HumanRequested" || kind == "HumanInput" {
            approvals += 1;
        }
    }
    assert_eq!(accepted, 2);
    assert_eq!(questions, 2);
    assert_eq!(approvals, 2);
    let canonical_text = String::from_utf8(canon(&owner.frames).concat()).unwrap();
    assert!(!canonical_text.contains("choice-a"));
    assert!(!canonical_text.contains("independent-comment-not-canonical"));
    let before = snapshot(&f.db);
    for _ in 0..2 {
        let (result, frames) = observer.load(&sid).await;
        assert_loaded(&result, &frames, &history);
    }
    assert_eq!(snapshot(&f.db), before);
    owner.close().await;
    observer.close().await;
}

#[tokio::test]
async fn independent_more_than_one_mebibyte_history_streams_without_widening_queue() {
    let f = Fixture::new("code");
    let sid = f
        .seed(None, false, json!({"blob":"x".repeat(600000)}))
        .await;
    let history = f.history(&sid);
    assert!(history.complete);
    let encoded = expected(&history);
    assert!(encoded.iter().map(Vec::len).sum::<usize>() > 1024 * 1024);
    assert!(encoded.iter().all(|v| v.len() < 1024 * 1024));
    let mut peer = Peer::new(f.open());
    peer.initialize(false).await;
    let before = snapshot(&f.db);
    let (reply, frames) = peer.load(&sid).await;
    assert_loaded(&reply, &frames, &history);
    assert_eq!(snapshot(&f.db), before);
    peer.close().await;
}

#[tokio::test]
async fn independent_legacy_expired_and_oversized_load_preflight_emits_no_history_or_view() {
    for kind in ["legacy", "expired", "oversize"] {
        let f = Fixture::new(if kind == "oversize" {
            "oversize"
        } else {
            "code"
        });
        let policy = if kind == "expired" {
            Some(RetentionPolicy::new(1, 8 * 1024 * 1024).unwrap())
        } else {
            None
        };
        let sid = f.seed(policy, kind == "legacy", json!({})).await;
        let mut peer = Peer::new(f.open());
        peer.initialize(false).await;
        let before = snapshot(&f.db);
        let (reply, frames) = peer.load(&sid).await;
        assert_eq!(
            reply["error"]["code"],
            if kind == "oversize" { -32013 } else { -32018 }
        );
        assert!(frames.iter().all(|v| v.value.get("method").is_none()));
        assert!(
            reply["error"]["data"]["correlationId"]
                .as_str()
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );
        assert_eq!(snapshot(&f.db), before);
        peer.close().await;
    }
}

#[tokio::test]
async fn independent_blocked_and_failed_history_flush_never_publish_early_load_success() {
    for fail in [false, true] {
        let f = Fixture::new("code");
        let sid = f.seed(None, false, json!({})).await;
        let history = f.history(&sid);
        let gate = Gate::new();
        let mut peer = Peer::gated(f.open(), Some(gate.clone()));
        peer.initialize(false).await;
        gate.arm(fail);
        let id = peer
            .send(
                "session/load",
                json!({"sessionId":sid,"cwd":"/ignored","mcpServers":[]}),
            )
            .await;
        let first = peer.next_frame().await;
        assert_eq!(first.value["method"], "session/update");
        tokio::time::timeout(Duration::from_secs(10), gate.entered.notified())
            .await
            .unwrap();
        assert!(
            peer.frames
                .iter()
                .all(|f| f.value["id"] != id || f.value.get("result").is_none())
        );
        if fail {
            let mut rest = String::new();
            tokio::time::timeout(
                Duration::from_secs(10),
                tokio::io::AsyncReadExt::read_to_string(&mut peer.reader, &mut rest),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(!rest.contains("readOnly"));
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(40), peer.task)
                    .await
                    .unwrap()
                    .unwrap(),
                Disconnect::Io
            );
        } else {
            gate.release();
            let result = peer.response(id).await;
            assert_loaded(&result, &peer.frames[1..], &history);
            peer.close().await;
        }
    }
}

#[tokio::test]
async fn independent_cross_conversation_matching_key_cannot_swap_live_control() {
    let f = Fixture::new("approval");
    let mut peer = Peer::new(f.open());
    peer.initialize(false).await;
    let a = peer.session().await;
    let b = peer.session().await;
    let first = peer
        .prompt(&a, f.start("origin-a", json!({"number":1})))
        .await;
    let op_a = operation(&first).clone();
    assert_eq!(op_a["status"], "waiting_human");
    let second = peer
        .prompt(&b, f.start("origin-b", json!({"number":2})))
        .await;
    let op_b = operation(&second).clone();
    assert_eq!(op_b["status"], "waiting_human");
    let before = snapshot(&f.db);
    let at = peer.frames.len();
    let replay = peer
        .prompt(&b, f.start("origin-a", json!({"number":1})))
        .await;
    assert_eq!(operation(&replay)["operationId"], op_a["operationId"]);
    assert!(canon(&peer.frames[at..]).is_empty());
    let inspection = peer.frames[at..]
        .iter()
        .find(|v| v.value["method"] == "_acpflow/view")
        .unwrap();
    assert_eq!(view(&inspection.value)["kind"], "inspection");
    assert_eq!(view(&inspection.value)["readOnly"], true);
    assert_eq!(view(&inspection.value)["conversationId"], a);
    assert_eq!(snapshot(&f.db), before);
    let current = pending(&mut peer, &b, &op_b).await;
    let request = current["approvals"][0].clone();
    assert!(
        peer.rpc("_acpflow/decision", decision(&b, &op_b, &request))
            .await
            .get("result")
            .is_some()
    );
    let done = peer.prompt(&b, continuation(&op_b)).await;
    assert_eq!(operation(&done)["status"], "succeeded");
    assert_eq!(
        pending(&mut peer, &a, &op_a).await["operation"]["status"],
        "waiting_human"
    );
    peer.writer
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":a}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    peer.writer.flush().await.unwrap();
    peer.until(|v| {
        v["method"] == "_acpflow/view" && view(v)["snapshot"]["operation"]["status"] == "cancelled"
    })
    .await;
    peer.close().await;
}
#[tokio::test]
async fn independent_foreign_principal_unknown_identity_and_revocation_never_replay() {
    let f = Fixture::new("code");
    let sid = f.seed(None, false, json!({})).await;
    let principal: String = Connection::open(&f.db)
        .unwrap()
        .query_row(
            "SELECT principal_id FROM integration_principals ORDER BY rowid LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let loaded = LoadedDefinition::load(&f.definition).unwrap();
    let foreign = f.profile.parent().unwrap().join("foreign.json");
    LaunchProfile::provision(
        &foreign,
        &f.db,
        &[Registration {
            id: "workflow",
            definition: &loaded,
            workspace: &f.root,
        }],
        Some(worker()),
    )
    .unwrap();
    let mut foreign_peer = Peer::new(LaunchProfile::open(&foreign).unwrap());
    foreign_peer.initialize(false).await;
    let before = snapshot(&f.db);
    for id in [&sid, "malformed", "00000000000000000000000000000000"] {
        let (reply, frames) = foreign_peer.load(id).await;
        assert!(reply.get("error").is_some());
        assert!(frames.iter().all(|f| f.value.get("method").is_none()));
    }
    assert_eq!(snapshot(&f.db), before);
    foreign_peer.close().await;
    let mut owner = Peer::new(f.open());
    owner.initialize(false).await;
    let (reply, _) = owner.load(&sid).await;
    assert!(reply.get("result").is_some());
    let (mut api, _) = f.open().connect().unwrap();
    api.revoke_principal(&principal).unwrap();
    let before = snapshot(&f.db);
    let (reply, frames) = owner.load(&sid).await;
    assert!(reply.get("error").is_some());
    assert!(frames.iter().all(|f| f.value.get("method").is_none()));
    assert_eq!(snapshot(&f.db), before);
    owner.close().await;
}
