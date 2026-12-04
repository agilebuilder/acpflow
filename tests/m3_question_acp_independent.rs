#![cfg(all(feature = "integration", feature = "test-hooks"))]
//! Independent outer ACP question/permission/approval combination verification.
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
        wire::Disconnect,
    },
    store::Store,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

const PEER: &str = r#"
import json,os,sys
mode,trace=sys.argv[1:]
sid='review-inner'
turn=0
prompt=None
target=os.path.join(os.getcwd(),'review-once.txt')
content='independent authorized bytes'
schema={'type':'object','properties':{'quantity':{'type':'integer'},'note':{'type':'string'}},'required':['quantity']}
def record(kind,**kw):
 with open(trace,'a',encoding='utf-8') as f: f.write(json.dumps(dict(kind=kind,**kw),separators=(',',':'))+'\n')
def send(v): print(json.dumps(v,separators=(',',':')),flush=True)
def result(i,r): send({'jsonrpc':'2.0','id':i,'result':r})
def finish():
 send({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':sid,'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'Completed independent non-secret work.'}}}})
 result(prompt,{'stopReason':'end_turn','usage':{'inputTokens':3,'outputTokens':4,'totalTokens':7}})
def permission():
 send({'jsonrpc':'2.0','id':'permit-'+str(turn),'method':'session/request_permission','params':{'sessionId':sid,'toolCall':{'toolCallId':'edit-review','kind':'edit','title':'Change review file','locations':[{'path':target}],'rawInput':{'path':target,'content':content}},'options':[{'optionId':'inner-once','name':'Once','kind':'allow_once'},{'optionId':'inner-deny','name':'Deny','kind':'reject_once'}]}})
for raw in sys.stdin:
 f=json.loads(raw);m=f.get('method');i=f.get('id')
 if m=='initialize': result(i,{'protocolVersion':1,'agentCapabilities':{},'_meta':{'acpflow/integration':{'v':1,'questionReplay':True}}})
 elif m=='session/new': result(i,{'sessionId':sid})
 elif m=='session/prompt':
  turn+=1;prompt=i;record('prompt',turn=turn)
  if mode=='combination' and turn>=3: permission()
  else: send({'jsonrpc':'2.0','id':'form-'+str(turn),'method':'elicitation/create','params':{'mode':'form','sessionId':sid,'message':'Choose a non-secret quantity.','requestedSchema':schema,'_meta':{'acpflow/integration':{'v':1,'questionId':'quantity','logicalId':'same-quantity'}}}})
 elif m=='session/cancel':
  record('cancel',turn=turn)
  result(prompt,{'stopReason':'cancelled','usage':{'inputTokens':3,'outputTokens':4,'totalTokens':7}});prompt=None
 elif m is None and str(i).startswith('form-'):
  r=f.get('result',{});pending=r.get('_meta',{}).get('acpflow/integration',{}).get('pending') is True
  record('answer',pending=pending,result=r,raw=raw.strip())
  if not pending:
   if mode=='combination': permission()
   else: finish()
 elif m is None and str(i).startswith('permit-'):
  o=f.get('result',{}).get('outcome',{});record('permission',outcome=o)
  if o.get('outcome')=='selected': send({'jsonrpc':'2.0','id':'write-first','method':'fs/write_text_file','params':{'sessionId':sid,'path':target,'content':content}})
 elif m is None and i=='write-first':
  record('write',first=True,ok='result' in f)
  send({'jsonrpc':'2.0','id':'write-second','method':'fs/write_text_file','params':{'sessionId':sid,'path':target,'content':content}})
 elif m is None and i=='write-second': record('write',first=False,ok='result' in f);finish()
"#;
fn schema() -> Value {
    json!({"type":"object","properties":{"quantity":{"type":"integer"},"note":{"type":"string"}},"required":["quantity"]})
}
async fn guard<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(45), f)
        .await
        .expect("independent real protocol progress")
}
struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    revision: String,
}
impl Fixture {
    fn new(mode: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let work = root.join("work");
        std::fs::create_dir(&work).unwrap();
        let private = root.join("protected");
        LaunchProfile::create_directory(&private).unwrap();
        let peer = root.join("independent-outer-peer.py");
        std::fs::write(&peer, PEER).unwrap();
        let python =
            std::env::var_os("PYTHON").expect("set existing Python3 path for independent Runtime");
        let mut nodes = json!([{"id":"worker","type":"agent","runtime":"peer","input":{"template":"Run the independent question scenario."},"output_contract":{"structured":"none"},"limits":{"timeout":"30s"}},{"id":"finish","type":"code","input":{"source":"flow.input"},"code":"return {ok: true};","limits":{"timeout_ms":5000}}]);
        let edges = if mode == "combination" {
            nodes.as_array_mut().unwrap().push(json!({"id":"approval","type":"approval","input":{"template":"Approve the business result."},"approve_edge":"yes","reject_edge":"no"}));
            json!([{"id":"s","from":"start","to":"worker"},{"id":"a","from":"worker","to":"approval"},{"id":"yes","from":"approval","to":"finish"},{"id":"no","from":"approval","to":"finish"},{"id":"e","from":"finish","to":"end"}])
        } else {
            json!([{"id":"s","from":"start","to":"worker"},{"id":"n","from":"worker","to":"finish"},{"id":"e","from":"finish","to":"end"}])
        };
        let source = root.join("flow.json");
        std::fs::write(&source,json!({"acpflow_version":"1","flow":{"id":"outer-independent","contract_version":"1","outputs":[{"name":"ok","from":"nodes.finish.output.structured.ok"}]},"runtimes":{"peer":{"command":PathBuf::from(python),"args":["-u",peer,mode,root.join("trace.jsonl")]}},"nodes":nodes,"edges":edges}).to_string()).unwrap();
        let loaded = LoadedDefinition::load(&source).unwrap();
        let db = root.join("engine.db");
        let profile = private.join("profile.json");
        let policy=QuestionPolicy::parse(&serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{"quantity":{"non_secret":true,"schema":schema()}}}})).unwrap()).unwrap();
        let catalog = LaunchProfile::provision_interactive(
            &profile,
            &db,
            &[Registration {
                id: "review",
                definition: &loaded,
                workspace: &work,
            }],
            &policy,
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            db,
            profile,
            revision: catalog[0].revision.clone(),
        }
    }
    fn events(&self) -> Vec<acpflow::event::Event> {
        Store::open_read_only(&self.db)
            .unwrap()
            .events(None)
            .unwrap()
    }
    fn count(&self, kind: &str) -> usize {
        self.events().iter().filter(|e| e.kind == kind).count()
    }
    fn trace(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.join("trace.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    }
    fn sql_count(&self, table: &str) -> i64 {
        let db = rusqlite::Connection::open_with_flags(
            &self.db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }
    fn answer_raw(&self) -> Option<String> {
        let db = rusqlite::Connection::open_with_flags(
            &self.db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        use rusqlite::OptionalExtension;
        db.query_row(
            "SELECT answer_json FROM integration_question_answers",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
    }
}
struct Client {
    read: BufReader<ReadHalf<DuplexStream>>,
    write: WriteHalf<DuplexStream>,
    pending: Vec<Value>,
    task: tokio::task::JoinHandle<Disconnect>,
    seq: usize,
}
impl Client {
    fn new(f: &Fixture) -> Self {
        let profile = LaunchProfile::open(&f.profile).unwrap();
        let (c, s) = tokio::io::duplex(65536);
        let (r, w) = tokio::io::split(s);
        let task = tokio::spawn(acp::serve(profile, r, w));
        let (r, write) = tokio::io::split(c);
        Self {
            read: BufReader::new(r),
            write,
            pending: vec![],
            task,
            seq: 0,
        }
    }
    async fn raw(&mut self, line: &str) {
        guard(self.write.write_all(format!("{line}\n").as_bytes()))
            .await
            .unwrap();
    }
    async fn send(&mut self, v: Value) {
        self.raw(&v.to_string()).await;
    }
    async fn next(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(
            guard(self.read.read_line(&mut line)).await.unwrap(),
            0,
            "outer connection closed"
        );
        serde_json::from_str(&line).unwrap()
    }
    async fn matching(&mut self, p: impl Fn(&Value) -> bool) -> Value {
        if let Some(i) = self.pending.iter().position(&p) {
            return self.pending.remove(i);
        }
        loop {
            let v = self.next().await;
            if p(&v) {
                return v;
            }
            self.pending.push(v);
        }
    }
    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.seq += 1;
        let id = format!("review-{}", self.seq);
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        self.matching(|v| v["id"] == id).await
    }
    async fn init(&mut self, missing: &str) -> String {
        let mut meta = json!({"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"interactions":true});
        if !missing.is_empty() && missing != "form" {
            meta.as_object_mut().unwrap().remove(missing);
        }
        let caps = if missing == "form" {
            json!({})
        } else {
            json!({"elicitation":{"form":{}}})
        };
        let result=self.rpc("initialize",json!({"protocolVersion":1,"clientCapabilities":caps,"_meta":{"acpflow/integration":meta}})).await;
        assert_eq!(
            result["result"]["_meta"]["acpflow/integration"]["interactions"],
            missing.is_empty()
        );
        self.rpc(
            "session/new",
            json!({"cwd":"/not-authority","mcpServers":[]}),
        )
        .await["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn start(&mut self, f: &Fixture, sid: &str) -> (Value, Value) {
        let cmd = json!({"v":1,"action":"start","workflow":"review","revision":f.revision,"input":{"api_key":"ordinary-private-fixture-value"},"idempotencyKey":"first"});
        let r = self.prompt(sid, cmd).await;
        assert!(r.get("error").is_none(), "start {r}");
        let q = self.matching(|v| v["method"] == "elicitation/create").await;
        self.pending.retain(|v| {
            !matches!(
                v["method"].as_str(),
                Some("session/update" | "_acpflow/view")
            )
        });
        (r, q)
    }
    async fn prompt(&mut self, sid: &str, cmd: Value) -> Value {
        self.rpc(
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":cmd.to_string()}]}),
        )
        .await
    }
    async fn snapshot(&mut self, sid: &str, op: &Value) -> Value {
        let r = self
            .rpc(
                "_acpflow/operation",
                json!({"v":1,"sessionId":sid,"operationId":op}),
            )
            .await;
        assert!(r.get("error").is_none(), "snapshot {r}");
        r["result"].clone()
    }
    async fn snapshot_notice(&mut self, p: impl Fn(&Value) -> bool) -> Value {
        loop {
            let v = self
                .matching(|v| {
                    v["method"] == "_acpflow/view"
                        && v.pointer("/params/_meta/acpflow~1integration/snapshot")
                            .is_some()
                })
                .await;
            let view = &v["params"]["_meta"]["acpflow/integration"];
            assert_eq!(view["kind"], "current");
            let s = view["snapshot"].clone();
            if s.get("operation").is_some() && p(&s) {
                return s;
            }
        }
    }
    async fn native(&mut self, q: &Value, outcome: &str, data: Option<Value>) {
        let mut r = json!({"action":outcome});
        if let Some(data) = data {
            r["content"] = data;
        }
        self.send(json!({"jsonrpc":"2.0","id":q["id"],"result":r}))
            .await;
    }
    async fn answer(&mut self, sid: &str, q: &Value, outcome: &str, data: Option<Value>) -> Value {
        self.rpc(
            "_acpflow/answer",
            json!({"sessionId":sid,"request":answer_command(q,outcome,data)}),
        )
        .await
    }
    async fn resume(&mut self, sid: &str, q: &Value) -> Value {
        self.prompt(sid,json!({"v":1,"action":"continue","operationId":meta(q)["operationId"],"controllerEpoch":meta(q)["controllerEpoch"]})).await
    }
    async fn stop(mut self) {
        self.write.shutdown().await.unwrap();
        assert_eq!(guard(self.task).await.unwrap(), Disconnect::Eof);
    }
}
fn meta(q: &Value) -> &Value {
    &q["params"]["_meta"]["acpflow/integration"]
}
fn answer_command(q: &Value, outcome: &str, data: Option<Value>) -> Value {
    let m = meta(q);
    let mut v = json!({"v":1,"action":"answer_question","operationId":m["operationId"],"controllerEpoch":m["controllerEpoch"],"requestId":m["requestId"],"generation":m["generation"],"outcome":outcome});
    if let Some(data) = data {
        v["data"] = data;
    }
    v
}

#[tokio::test]
async fn independent_each_missing_capability_refuses_before_creating_any_flow() {
    for missing in [
        "workflowApproval",
        "explicitContinue",
        "toolPermissions",
        "interactions",
        "form",
    ] {
        let f = Fixture::new("normal");
        let mut c = Client::new(&f);
        let sid = c.init(missing).await;
        let r=c.prompt(&sid,json!({"v":1,"action":"start","workflow":"review","revision":f.revision,"input":{},"idempotencyKey":"refused"})).await;
        assert_eq!(r["error"]["code"], -32012, "{missing}: {r}");
        assert_eq!(f.sql_count("flow_instances"), 0);
        assert!(f.trace().is_empty());
        c.stop().await;
    }
}

#[tokio::test]
async fn independent_native_three_outcomes_use_shared_receipts_explicit_continue_and_exact_u64() {
    for outcome in ["accept", "decline", "cancel"] {
        let f = Fixture::new("normal");
        let mut c = Client::new(&f);
        let sid = c.init("").await;
        let (_, q) = c.start(&f, &sid).await;
        assert_eq!(meta(&q)["kind"], "question");
        assert_eq!(meta(&q)["contentNotice"], "untrusted_business_content");
        assert_eq!(q["params"]["requestedSchema"], schema());
        let data = (outcome == "accept").then(
            || json!({"quantity":9_223_372_036_854_775_809u64,"note":"exact non-secret input"}),
        );
        c.native(&q, outcome, data.clone()).await;
        let answered = c
            .snapshot_notice(|s| s["continuationRequired"] == true)
            .await;
        assert_eq!(answered["operation"]["status"], "running");
        assert_eq!(f.count("QuestionAnswered"), 1);
        assert_eq!(f.count("QuestionConsumed"), 0);
        assert_eq!(
            f.trace().iter().filter(|v| v["kind"] == "prompt").count(),
            1
        );
        let first = c.answer(&sid, &q, outcome, data.clone()).await;
        assert!(first.get("error").is_none(), "{first}");
        let duplicate = c.answer(&sid, &q, outcome, data.clone()).await;
        assert_eq!(first["result"], duplicate["result"]);
        let conflict = c
            .answer(
                &sid,
                &q,
                if outcome == "decline" {
                    "cancel"
                } else {
                    "decline"
                },
                None,
            )
            .await;
        assert!(conflict.get("error").is_some());
        assert_eq!(f.count("QuestionAnswered"), 1);
        let end = c.resume(&sid, &q).await;
        assert!(end.get("error").is_none(), "continue {end}");
        let snap = c.snapshot(&sid, &meta(&q)["operationId"]).await;
        assert_eq!(snap["operation"]["status"], "succeeded");
        assert_eq!(f.count("QuestionConsumed"), 1);
        assert_eq!(f.count("CancelRequested"), 0);
        let answer = f
            .trace()
            .into_iter()
            .find(|v| v["kind"] == "answer" && v["pending"] == false)
            .unwrap();
        assert_eq!(answer["result"]["action"], outcome);
        if outcome == "accept" {
            assert_eq!(answer["result"]["content"], data.unwrap());
            assert!(
                answer["raw"]
                    .as_str()
                    .unwrap()
                    .contains("9223372036854775809")
            );
            assert!(f.answer_raw().unwrap().contains("9223372036854775809"));
        } else {
            assert!(answer["result"].get("content").is_none());
        }
        for event in f.events().iter().filter(|e| e.kind.starts_with("Question")) {
            assert!(!event.payload.to_string().contains("exact non-secret input"));
            assert!(!event.payload.to_string().contains("9223372036854775809"));
        }
        acpflow::recovery::scan(&Store::open_read_only(&f.db).unwrap()).unwrap();
        c.stop().await;
    }
}

#[tokio::test]
async fn independent_invalid_native_and_known_input_answers_stay_pending_then_correct_shared_answer()
 {
    for mode in ["schema", "sensitive", "duplicate"] {
        let f = Fixture::new("normal");
        let mut c = Client::new(&f);
        let sid = c.init("").await;
        let (_, q) = c.start(&f, &sid).await;
        if mode == "duplicate" {
            c.raw(&format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{"action":"accept","content":{{"quantity":1,"quantity":2}}}}}}"#,q["id"])).await;
        } else {
            let data = if mode == "schema" {
                json!({"quantity":"bad"})
            } else {
                json!({"quantity":1,"note":"ordinary-private-fixture-value"})
            };
            c.native(&q, "accept", Some(data)).await;
        }
        let pending = c
            .snapshot_notice(|s| s["operation"]["status"] == "waiting_human")
            .await;
        assert_eq!(pending["questions"][0]["status"], "pending");
        assert_eq!(f.count("QuestionAnswered"), 0);
        assert_eq!(f.sql_count("integration_question_answers"), 0);
        let good = c
            .answer(&sid, &q, "accept", Some(json!({"quantity":2})))
            .await;
        assert!(good.get("error").is_none(), "{good}");
        assert_eq!(f.count("QuestionConsumed"), 0);
        assert!(c.resume(&sid, &q).await.get("error").is_none());
        assert_eq!(
            c.snapshot(&sid, &meta(&q)["operationId"]).await["operation"]["status"],
            "succeeded"
        );
        c.stop().await;
    }
}

#[tokio::test]
async fn independent_shared_answer_fences_session_epoch_generation_operation_and_kind() {
    let f = Fixture::new("normal");
    let mut c = Client::new(&f);
    let sid = c.init("").await;
    let (_, q) = c.start(&f, &sid).await;
    let foreign = c
        .rpc("session/new", json!({"cwd":"/ignored","mcpServers":[]}))
        .await["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_owned();
    let good = answer_command(&q, "accept", Some(json!({"quantity":1})));
    let before = f.events().len();
    for field in [
        "session",
        "controllerEpoch",
        "generation",
        "operationId",
        "requestId",
        "kind",
    ] {
        let mut command = good.clone();
        let session = if field == "session" {
            foreign.clone()
        } else {
            sid.clone()
        };
        match field {
            "controllerEpoch" => command[field] = json!(2),
            "generation" => command[field] = json!(2),
            "operationId" => command[field] = json!("op_00000000000000000000000000000000"),
            "requestId" => command[field] = json!("not-offered"),
            "kind" => {
                command.as_object_mut().unwrap().remove("outcome");
                command.as_object_mut().unwrap().remove("data");
                command["action"] = json!("decide");
                command["decision"] = json!("approve");
            }
            _ => {}
        }
        let r = c
            .rpc(
                "_acpflow/answer",
                json!({"sessionId":session,"request":command}),
            )
            .await;
        assert!(r.get("error").is_some(), "{field}: {r}");
        assert_eq!(f.events().len(), before);
    }
    let wrong = c
        .rpc("_acpflow/decision", json!({"sessionId":sid,"request":good}))
        .await;
    assert!(wrong.get("error").is_some());
    assert_eq!(f.events().len(), before);
    assert!(
        c.answer(&sid, &q, "accept", Some(json!({"quantity":1})))
            .await
            .get("error")
            .is_none()
    );
    assert!(c.resume(&sid, &q).await.get("error").is_none());
    c.stop().await;
}

#[tokio::test]
async fn independent_raw_extension_duplicate_is_rejected_before_sdk_and_persistence() {
    let f = Fixture::new("normal");
    let mut c = Client::new(&f);
    let sid = c.init("").await;
    let (_, q) = c.start(&f, &sid).await;
    let mut command = answer_command(&q, "accept", Some(json!({"quantity":1}))).to_string();
    command = command.replace("\"quantity\":1", "\"quantity\":1,\"quantity\":2");
    c.raw(&format!(r#"{{"jsonrpc":"2.0","id":"dup-raw","method":"_acpflow/answer","params":{{"sessionId":{},"request":{command}}}}}"#,json!(sid))).await;
    assert_eq!(guard(c.task).await.unwrap(), Disconnect::InvalidFrame);
    assert_eq!(f.count("QuestionAnswered"), 0);
    assert_eq!(f.sql_count("integration_question_answers"), 0);
    assert_eq!(f.count("QuestionConsumed"), 0);
}

#[tokio::test]
async fn independent_both_flow_cancel_orders_fence_late_native_replies() {
    for first_answer in [false, true] {
        let f = Fixture::new("normal");
        let mut c = Client::new(&f);
        let sid = c.init("").await;
        let (_, q) = c.start(&f, &sid).await;
        if first_answer {
            assert!(
                c.answer(&sid, &q, "accept", Some(json!({"quantity":3})))
                    .await
                    .get("error")
                    .is_none()
            );
        }
        let original = f.answer_raw();
        c.send(json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":sid}}))
            .await;
        c.snapshot_notice(|s| s["operation"]["status"] == "cancelled")
            .await;
        c.native(&q, "accept", Some(json!({"quantity":3}))).await;
        // A following authenticated snapshot is an ordered read-side barrier after the late reply.
        let snap = c.snapshot(&sid, &meta(&q)["operationId"]).await;
        assert_eq!(snap["operation"]["status"], "cancelled");
        assert_eq!(f.answer_raw(), original);
        assert_eq!(f.count("QuestionAnswered"), usize::from(first_answer));
        assert_eq!(f.count("QuestionConsumed"), 0);
        assert_eq!(
            f.trace().iter().filter(|v| v["kind"] == "prompt").count(),
            1
        );
        c.stop().await;
    }
}

#[tokio::test]
async fn independent_one_interactive_profile_keeps_question_permission_approval_distinct_and_writes_once()
 {
    let f = Fixture::new("combination");
    let mut c = Client::new(&f);
    let sid = c.init("").await;
    let (_, q) = c.start(&f, &sid).await;
    c.native(&q, "accept", Some(json!({"quantity":1}))).await;
    c.snapshot_notice(|s| s["continuationRequired"] == true)
        .await;
    assert_eq!(f.count("PermissionConsumed"), 0);
    assert!(!f.root.join("work/review-once.txt").exists());
    assert!(c.resume(&sid, &q).await.get("error").is_none());
    let p = c
        .matching(|v| v["method"] == "session/request_permission")
        .await;
    assert_eq!(meta(&p)["kind"], "permission");
    assert_eq!(f.count("QuestionConsumed"), 1);
    assert_eq!(f.sql_count("integration_interaction_slots"), 1);
    let reused = c
        .answer(&sid, &q, "accept", Some(json!({"quantity":1})))
        .await;
    assert!(reused.get("error").is_none());
    assert_eq!(f.count("PermissionConsumed"), 0);
    let permit = p["params"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["kind"] == "allow_once")
        .unwrap()["optionId"]
        .clone();
    c.pending.retain(|v| {
        !matches!(
            v["method"].as_str(),
            Some("session/update" | "_acpflow/view")
        )
    });
    c.send(json!({"jsonrpc":"2.0","id":p["id"],"result":{"outcome":{"outcome":"selected","optionId":permit}}})).await;
    c.snapshot_notice(|s| s["continuationRequired"] == true)
        .await;
    assert!(!f.root.join("work/review-once.txt").exists());
    assert!(c.resume(&sid, &q).await.get("error").is_none());
    let snap = c.snapshot(&sid, &meta(&q)["operationId"]).await;
    assert_eq!(snap["operation"]["status"], "waiting_human");
    assert_eq!(snap["approvals"].as_array().unwrap().len(), 1);
    let a = &snap["approvals"][0];
    assert_eq!(a["kind"], "approval");
    assert_eq!(
        std::fs::read_to_string(f.root.join("work/review-once.txt")).unwrap(),
        "independent authorized bytes"
    );
    let writes: Vec<_> = f
        .trace()
        .into_iter()
        .filter(|v| v["kind"] == "write")
        .collect();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0]["ok"], true);
    assert_eq!(writes[1]["ok"], false);
    assert_eq!(f.count("PermissionConsumed"), 1);
    let bad = answer_command(&q, "accept", Some(json!({"quantity":1})));
    let mut wrong = bad.clone();
    wrong["requestId"] = a["requestId"].clone();
    wrong["generation"] = a["generation"].clone();
    assert!(
        c.rpc("_acpflow/answer", json!({"sessionId":sid,"request":wrong}))
            .await
            .get("error")
            .is_some()
    );
    let d=c.rpc("_acpflow/decision",json!({"sessionId":sid,"request":{"v":1,"action":"decide","operationId":meta(&q)["operationId"],"controllerEpoch":meta(&q)["controllerEpoch"],"requestId":a["requestId"],"generation":a["generation"],"decision":"approve"}})).await;
    assert!(d.get("error").is_none(), "{d}");
    let final_continue = c.resume(&sid, &q).await;
    if final_continue.get("error").is_some() {
        let preserved = tempfile::Builder::new()
            .prefix("acpflow-question-failure-")
            .tempdir()
            .unwrap()
            .keep();
        for name in [
            "engine.db",
            "engine.db-wal",
            "engine.db-shm",
            "trace.jsonl",
            "flow.json",
            "independent-outer-peer.py",
        ] {
            let original = f.root.join(name);
            if original.is_file() {
                std::fs::copy(original, preserved.join(name)).unwrap();
            }
        }
        std::fs::write(
            preserved.join("final-continue.json"),
            final_continue.to_string(),
        )
        .unwrap();
    }
    assert!(
        final_continue.get("error").is_none(),
        "final continue={final_continue}; events={:#?}",
        f.events()
    );
    assert_eq!(
        c.snapshot(&sid, &meta(&q)["operationId"]).await["operation"]["status"],
        "succeeded"
    );
    assert_eq!(f.count("QuestionAnswered"), 1);
    assert_eq!(f.count("QuestionConsumed"), 1);
    assert_eq!(f.count("PermissionConsumed"), 1);
    assert_eq!(
        f.events()
            .iter()
            .filter(|e| e.kind == "HumanResumed"
                && e.node_instance_id.as_deref() == a["nodeId"].as_str())
            .count(),
        1
    );
    assert_eq!(f.sql_count("integration_interaction_slots"), 0);
    acpflow::recovery::scan(&Store::open_read_only(&f.db).unwrap()).unwrap();
    c.stop().await;
}
