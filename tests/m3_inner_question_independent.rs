#![cfg(all(feature = "integration", feature = "test-hooks"))]
use acpflow::{
    definition::LoadedDefinition,
    event::Event,
    integration::{
        facade::{Caller, Credential, Integration},
        live::LiveController,
        question::QuestionPolicy,
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

// Independently authored protocol peer. No root test fixture or implementation
// helper is imported. Trace files contain only this case's synthetic non-secret
// protocol facts/data, never real credentials or a process argv/env probe.
const PEER: &str = r#"
import json, os, sys
from pathlib import Path
mode, trace, seed = sys.argv[1:]
seed = Path(seed)
boot = int(seed.read_text()) + 1 if seed.exists() else 1
seed.write_text(str(boot))
sid = 'independent-session-' + str(boot)
prompt = None
turn = 0
request = 0
replies = 0
answer_action = None
schema = {'type':'object','properties':{'layout':{'type':'string','enum':['short','full']},'copies':{'type':'integer','minimum':1,'maximum':3},'note':{'type':'string'}},'required':['layout']}
def record(kind, **data):
    with open(trace, 'a', encoding='utf-8') as f:
        f.write(json.dumps(dict(kind=kind,boot=boot,**data), separators=(',',':'))+'\n')
def send(value):
    print(json.dumps(value, separators=(',',':')), flush=True)
def result(identity, value):
    send({'jsonrpc':'2.0','id':identity,'result':value})
def usage(first):
    return {'inputTokens':2 if first else 5,'outputTokens':3 if first else 7,'totalTokens':5 if first else 12,'cachedReadTokens':0,'cachedWriteTokens':0}
def finish(action):
    global prompt
    text = '```json\n' + json.dumps({'action':action,'reply_seen':True}) + '\n```'
    send({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':sid,'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':text}}}})
    result(prompt,{'stopReason':'end_turn','usage':usage(False)})
    prompt = None
def ask():
    global request
    request += 1
    qschema = json.loads(json.dumps(schema))
    logical = 'persistent_question'
    message = 'Select the independent output layout.'
    if turn > 1 or boot > 1:
        if mode == 'changed_message': message += ' Altered.'
        if mode == 'changed_logical': logical = 'different_question'
        if mode == 'changed_schema': qschema['properties']['copies']['maximum'] = 2
    if mode == 'sensitive_source': message += ' ordinary-known-fixture-value'
    if mode == 'sensitive_schema': qschema['properties']['note']['sensitive'] = True
    params = {'mode':'form','sessionId':'wrong-session' if mode=='wrong_session' else sid,'message':message,'requestedSchema':qschema,'_meta':{'acpflow/integration':{'v':1,'questionId':'format_request','logicalId':logical}}}
    if mode == 'undeclared': params['_meta']['acpflow/integration']['questionId'] = 'not_declared'
    if mode == 'url':
        params = {'mode':'url','sessionId':sid,'message':message,'url':'https://untrusted.invalid/never-fetch','elicitationId':'url-test'}
    frame = {'jsonrpc':'2.0','id':'independent-q-'+str(request),'method':'elicitation/create','params':params}
    record('question_sent', id=frame['id'],logical=logical,sid=params['sessionId'])
    if mode == 'duplicate_schema':
        raw = json.dumps(frame,separators=(',',':')).replace('"type":"object"','"type":"object","type":"object"',1)
        print(raw,flush=True)
    else: send(frame)
for raw in sys.stdin:
    frame = json.loads(raw)
    method = frame.get('method')
    if method == 'initialize':
        p = frame['params']
        record('initialize',form='form' in p.get('clientCapabilities',{}).get('elicitation',{}),replay=p.get('_meta',{}).get('acpflow/integration',{}).get('questionReplay'))
        result(frame['id'],{'protocolVersion':1,'agentCapabilities':{},'_meta':{'acpflow/integration':{'v':1,'questionReplay':mode!='unnegotiated'}}})
    elif method == 'session/new':
        result(frame['id'],{'sessionId':sid})
    elif method == 'session/resume':
        record('resume_refused')
        send({'jsonrpc':'2.0','id':frame['id'],'error':{'code':-32002,'message':'session unavailable'}})
    elif method == 'session/prompt':
        prompt = frame['id']; turn += 1
        record('prompt',turn=turn)
        ask()
    elif method == 'session/cancel':
        record('prompt_cancel')
        if prompt is not None:
            result(prompt,{'stopReason':'cancelled','usage':usage(True)})
            prompt = None
        if mode == 'rebuild' and boot == 1:
            record('exit_after_cancel')
            os._exit(0)
    elif method is None and str(frame.get('id','')).startswith('independent-q-'):
        if 'error' in frame:
            record('question_error',code=frame['error'].get('code'),has_data='data' in frame['error'])
            finish('refused')
            continue
        value = frame['result']; replies += 1
        pending = value.get('_meta',{}).get('acpflow/integration',{}).get('pending') is True
        record('question_result',id=frame['id'],pending=pending,action=value.get('action'),content=value.get('content'))
        if pending: continue
        answer_action = value['action']
        if mode == 'repeat' and replies == 2:
            ask()
        elif mode == 'write_probe':
            send({'jsonrpc':'2.0','id':'independent-fs','method':'fs/write_text_file','params':{'sessionId':sid,'path':os.path.join(os.getcwd(),'forbidden.txt'),'content':'must not be written'}})
        else: finish(answer_action)
    elif method is None and frame.get('id') == 'independent-fs':
        record('write_probe',denied='error' in frame)
        finish(answer_action)
"#;

fn schema() -> Value {
    json!({"type":"object","properties":{"layout":{"type":"string","enum":["short","full"]},"copies":{"type":"integer","minimum":1,"maximum":3},"note":{"type":"string"}},"required":["layout"]})
}
fn policy() -> QuestionPolicy {
    QuestionPolicy::parse(&serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{"format_request":{"non_secret":true,"schema":schema()}}}})).unwrap()).unwrap()
}
fn python() -> PathBuf {
    if let Some(command) = std::env::var_os("PYTHON") {
        let output = Command::new(command)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .expect("explicit test Python must run");
        assert!(
            output.status.success(),
            "explicit test Python must be Python3"
        );
        return PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    }
    for command in ["python3", "python"] {
        if let Ok(output) = Command::new(command)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            && output.status.success()
        {
            return PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
        }
    }
    panic!("Python3 required for independent native protocol qualification");
}
fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
struct Lab {
    _temp: tempfile::TempDir,
    root: PathBuf,
    db: PathBuf,
    api: Integration,
    caller: Caller,
    principal: String,
    credential: Credential,
    live: LiveController,
    operation: String,
    events: Arc<Mutex<Vec<Event>>>,
    exits: Arc<AtomicUsize>,
    exit_notice: Arc<Notify>,
}

impl Lab {
    async fn new(mode: &str, input: Value, interactive: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let peer = root.join("independent-peer.py");
        std::fs::write(&peer, PEER).unwrap();
        std::fs::write(root.join("response.schema.json"),serde_json::to_vec(&json!({"type":"object","properties":{"action":{"type":"string"},"reply_seen":{"type":"boolean"}},"required":["action","reply_seen"],"additionalProperties":false})).unwrap()).unwrap();
        let document = json!({
            "acpflow_version":"1",
            "flow":{"id":"independent-native-question","contract_version":"1","outputs":[{"name":"action","from":"nodes.finish.output.structured.action"}]},
            "runtimes":{"independent":{"command":python(),"args":["-u",peer,mode,root.join("trace.jsonl"),root.join("boots")] }},
            "nodes":[
                {"id":"worker","type":"agent","runtime":"independent","input":{"template":"Perform this independent protocol case."},"output_contract":{"structured":"json_final","schema_ref":"response.schema.json"},"limits":{"timeout":"30s"}},
                {"id":"finish","type":"code","input":{"source":"nodes.worker.output"},"code":"return {action: input.structured.action};","limits":{"timeout_ms":5000}}
            ],
            "edges":[{"id":"start","from":"start","to":"worker"},{"id":"next","from":"worker","to":"finish"},{"id":"done","from":"finish","to":"end"}]
        });
        let file = root.join("workflow.json");
        std::fs::write(&file, serde_json::to_vec(&document).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&file).unwrap();
        let db = root.join("engine.db");
        let mut store = Store::open(&db).unwrap();
        store.enable_integration().unwrap();
        if interactive {
            store.enable_integration_questions().unwrap();
        }
        let mut api = Integration::setup(store).unwrap();
        let revision = if interactive {
            api.register_interactive_workflow("independent", &definition, &root, &policy())
                .unwrap()
        } else {
            api.register_permission_workflow("independent", &definition, &root)
                .unwrap()
        };
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "independent", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let receipt=api.start(&caller,&request(json!({"v":1,"action":"start","workflow":"independent","revision":revision,"input":input,"idempotencyKey":"independent-first"}))).unwrap();
        let operation = receipt.view.operation_id.clone();
        let events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let exits = Arc::new(AtomicUsize::new(0));
        let exit_notice = Arc::new(Notify::new());
        let (observed, exit_count, notice) = (events.clone(), exits.clone(), exit_notice.clone());
        let live = receipt
            .controller
            .unwrap()
            .into_live(
                &caller,
                Arc::new(move |event| {
                    observed.lock().unwrap().push(event.clone());
                    if event.kind == "process_exit" {
                        exit_count.fetch_add(1, Ordering::Release);
                        notice.notify_waiters();
                    }
                    Ok(())
                }),
                Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
            )
            .unwrap();
        Self {
            _temp: temp,
            root,
            db,
            api,
            caller,
            principal,
            credential,
            live,
            operation,
            events,
            exits,
            exit_notice,
        }
    }
    async fn waiting(&mut self) -> Value {
        let result = tokio::time::timeout(Duration::from_secs(45), self.live.drive_initial())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.status, FlowStatus::WaitingHuman);
        let views = self.api.questions(&self.caller, &self.operation).unwrap();
        assert_eq!(views.len(), 1);
        let view = serde_json::to_value(&views[0]).unwrap();
        assert_eq!(view["kind"], "question");
        assert_eq!(view["contentNotice"], "untrusted_business_content");
        assert_eq!(view["attempt"], 1);
        assert_eq!(view["generation"], 1);
        assert_eq!(view["schema"], schema());
        assert_eq!(view["message"], "Select the independent output layout.");
        assert!(view.get("data").is_none());
        assert!(view.get("recordCommitment").is_none());
        view
    }
    fn answer(&self, view: &Value, outcome: &str, data: Option<Value>) -> Request {
        let mut value = json!({"v":1,"action":"answer_question","operationId":self.operation,"controllerEpoch":1,"requestId":view["requestId"],"generation":view["generation"],"outcome":outcome});
        if let Some(data) = data {
            value["data"] = data;
        }
        request(value)
    }
    fn next(&self) -> Request {
        request(json!({"v":1,"action":"continue","operationId":self.operation,"controllerEpoch":1}))
    }
    fn cancel(&self) -> Request {
        request(json!({"v":1,"action":"cancel","operationId":self.operation,"controllerEpoch":1}))
    }
    fn scalar(&self, sql: &str) -> i64 {
        Connection::open(&self.db)
            .unwrap()
            .query_row(sql, [], |r| r.get(0))
            .unwrap()
    }
    fn snapshot(&self) -> String {
        use rusqlite::types::ValueRef;
        use sha2::{Digest, Sha256};
        let db = Connection::open_with_flags(&self.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
        let mut names=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
        let names = names
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let mut hash = Sha256::new();
        for name in names {
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name.as_bytes());
            let mut q = db
                .prepare(&format!(
                    "SELECT * FROM \"{}\" ORDER BY rowid",
                    name.replace('"', "\"\"")
                ))
                .unwrap();
            let columns = q.column_count();
            let mut rows = q.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                hash.update([255]);
                hash.update((columns as u64).to_le_bytes());
                for column in 0..columns {
                    match row.get_ref(column).unwrap() {
                        ValueRef::Null => hash.update([0]),
                        ValueRef::Integer(v) => {
                            hash.update([1]);
                            hash.update(v.to_le_bytes());
                        }
                        ValueRef::Real(v) => {
                            hash.update([2]);
                            hash.update(v.to_bits().to_le_bytes());
                        }
                        ValueRef::Text(v) => {
                            hash.update([3]);
                            hash.update((v.len() as u64).to_le_bytes());
                            hash.update(v);
                        }
                        ValueRef::Blob(v) => {
                            hash.update([4]);
                            hash.update((v.len() as u64).to_le_bytes());
                            hash.update(v);
                        }
                    }
                }
            }
        }
        format!("{:x}", hash.finalize())
    }
    fn trace(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.join("trace.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn count(&self, kind: &str) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    fn durable_events(&self) -> Vec<Event> {
        Store::open_read_only(&self.db)
            .unwrap()
            .events(None)
            .unwrap()
    }
    fn durable_count(&self, kind: &str) -> usize {
        self.durable_events()
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    fn sequence(&self) -> i64 {
        Store::open_read_only(&self.db)
            .unwrap()
            .latest_sequence()
            .unwrap()
    }
    async fn complete(&mut self) -> FlowStatus {
        let next = self.next();
        tokio::time::timeout(
            Duration::from_secs(45),
            self.live.continue_operation(&self.caller, &next),
        )
        .await
        .unwrap()
        .unwrap()
        .status
    }
    async fn clean_cancel(&mut self) {
        self.live
            .control()
            .cancel(&self.caller, &self.cancel())
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(45), self.live.finish_cancelled())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.status, FlowStatus::Cancelled);
    }
}

#[tokio::test]
async fn independent_actual_accept_reissues_fresh_rpc_once_and_totals_actual_turns() {
    let mut lab = Lab::new("repeat", json!({}), true).await;
    let view = lab.waiting().await;
    let before = lab.sequence();
    let pending_continue = lab.next();
    assert!(
        lab.live
            .continue_operation(&lab.caller, &pending_continue)
            .await
            .is_err()
    );
    assert_eq!(lab.sequence(), before);
    let command = lab.answer(&view, "accept", Some(json!({"layout":"full","copies":2})));
    let receipt = lab
        .live
        .control()
        .answer_question(&lab.caller, &command)
        .unwrap();
    let receipt = serde_json::to_value(receipt).unwrap();
    assert_eq!(receipt["hasData"], true);
    assert_eq!(receipt["continuationRequired"], true);
    assert!(receipt.get("data").is_none());
    assert!(receipt.get("content").is_none());
    assert!(receipt.get("recordCommitment").is_none());
    let answered = lab.sequence();
    lab.live
        .control()
        .answer_question(&lab.caller, &command)
        .unwrap();
    assert_eq!(lab.sequence(), answered);
    assert_eq!(lab.durable_count("prompt_dispatch"), 1);
    assert_eq!(lab.complete().await, FlowStatus::Succeeded);
    let trace = lab.trace();
    let init = trace.iter().find(|t| t["kind"] == "initialize").unwrap();
    assert_eq!(init["form"], true);
    assert_eq!(init["replay"], true);
    let replies = trace
        .iter()
        .filter(|t| t["kind"] == "question_result")
        .collect::<Vec<_>>();
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["pending"], true);
    assert_eq!(replies[0]["action"], "cancel");
    assert!(replies[0]["content"].is_null());
    assert_ne!(replies[0]["id"], replies[1]["id"]);
    assert_ne!(replies[1]["id"], replies[2]["id"]);
    assert_eq!(replies[1]["content"], json!({"layout":"full","copies":2}));
    assert_eq!(replies[2]["content"], replies[1]["content"]);
    assert_eq!(lab.durable_count("QuestionRequested"), 1);
    assert_eq!(lab.durable_count("QuestionAnswered"), 1);
    assert_eq!(lab.durable_count("QuestionConsumed"), 1);
    assert_eq!(lab.durable_count("prompt_dispatch"), 2);
    assert_eq!(lab.durable_count("process_spawned"), 1);
    assert_eq!(lab.durable_count("cancel_sent"), 1);
    let summary = lab.api.snapshot(&lab.caller, &lab.operation).unwrap();
    assert_eq!(summary.usage.turns, 2);
    assert_eq!(summary.usage.input_tokens.known_sum, 7);
    assert_eq!(summary.usage.output_tokens.known_sum, 10);
    assert!(summary.usage.input_tokens.complete);
    assert!(summary.usage.output_tokens.complete);
    let done = lab.sequence();
    let again = lab
        .live
        .control()
        .answer_question(&lab.caller, &command)
        .unwrap();
    assert!(!again.continuation_required);
    assert_eq!(lab.sequence(), done);
    assert_eq!(lab.complete().await, FlowStatus::Succeeded);
    assert_eq!(lab.sequence(), done);
    let events = lab.durable_events();
    for event in events.iter().filter(|e| e.kind.starts_with("Question")) {
        assert!(event.payload.get("message").is_none());
        assert!(event.payload.get("schema").is_none());
        assert!(event.payload.get("data").is_none());
        assert!(event.payload.get("key").is_none());
    }
    acpflow::recovery::scan(&Store::open_read_only(&lab.db).unwrap()).unwrap();
}

#[tokio::test]
async fn independent_decline_cancel_and_answer_data_are_not_permission_grants() {
    for outcome in ["decline", "cancel"] {
        let mut lab = Lab::new("ordinary", json!({}), true).await;
        let view = lab.waiting().await;
        lab.live
            .control()
            .answer_question(&lab.caller, &lab.answer(&view, outcome, None))
            .unwrap();
        assert_eq!(lab.complete().await, FlowStatus::Succeeded);
        let trace = lab.trace();
        let final_reply = trace
            .iter()
            .filter(|t| t["kind"] == "question_result" && t["pending"] == false)
            .collect::<Vec<_>>();
        assert_eq!(final_reply.len(), 1);
        assert_eq!(final_reply[0]["action"], outcome);
        assert!(final_reply[0]["content"].is_null());
        assert_eq!(lab.count("QuestionConsumed"), 1);
        assert_eq!(lab.count("CancelRequested"), 0);
    }
    let mut lab = Lab::new("write_probe", json!({}), true).await;
    let view = lab.waiting().await;
    lab.live
        .control()
        .answer_question(
            &lab.caller,
            &lab.answer(&view, "accept", Some(json!({"layout":"full"}))),
        )
        .unwrap();
    assert_eq!(lab.complete().await, FlowStatus::Succeeded);
    assert!(!lab.root.join("forbidden.txt").exists());
    assert_eq!(
        lab.trace()
            .iter()
            .find(|t| t["kind"] == "write_probe")
            .unwrap()["denied"],
        true
    );
    assert_eq!(lab.count("PermissionConsumed"), 0);
    assert_eq!(lab.count("HumanInput"), 0);
}

#[tokio::test]
async fn independent_scoped_commands_and_conflicting_answers_leave_native_state_unchanged() {
    let mut lab = Lab::new("ordinary", json!({}), true).await;
    let view = lab.waiting().await;
    let command = lab.answer(&view, "accept", Some(json!({"layout":"short"})));
    let other_session = lab
        .api
        .authenticate(&lab.principal, &lab.credential)
        .unwrap();
    assert_eq!(
        lab.api
            .questions(&other_session, &lab.operation)
            .unwrap()
            .len(),
        1
    );
    let control = lab.live.control();
    let before = lab.sequence();
    let before_rows = lab.snapshot();
    assert!(control.answer_question(&other_session, &command).is_err());
    let base = serde_json::to_value(&command).unwrap();
    for (field, value) in [
        ("controllerEpoch", json!(2)),
        ("generation", json!(2)),
        ("operationId", json!(format!("op_{}", "f".repeat(32)))),
        ("requestId", json!(format!("permission:{}", "a".repeat(64)))),
    ] {
        let mut wrong = base.clone();
        wrong[field] = value;
        assert!(
            control
                .answer_question(&lab.caller, &request(wrong))
                .is_err()
        );
    }
    let wrong_kind = request(
        json!({"v":1,"action":"decide","operationId":lab.operation,"controllerEpoch":1,"requestId":view["requestId"],"generation":1,"decision":"approve"}),
    );
    assert!(control.decide(&lab.caller, &wrong_kind).is_err());
    assert!(
        control
            .answer_question(
                &lab.caller,
                &lab.answer(&view, "accept", Some(json!({"layout":"not_offered"})))
            )
            .is_err()
    );
    assert_eq!(lab.sequence(), before);
    assert_eq!(lab.snapshot(), before_rows);
    assert_eq!(
        lab.scalar("SELECT count(*) FROM integration_question_answers"),
        0
    );
    control.answer_question(&lab.caller, &command).unwrap();
    let answered = lab.sequence();
    assert!(
        control
            .answer_question(&lab.caller, &lab.answer(&view, "decline", None))
            .is_err()
    );
    assert_eq!(lab.sequence(), answered);
    assert_eq!(lab.count("prompt_dispatch"), 1);
    assert_eq!(lab.count("QuestionConsumed"), 0);
    assert_eq!(lab.complete().await, FlowStatus::Succeeded);
}

#[tokio::test]
async fn independent_both_cancel_orders_preserve_committed_answer_and_do_not_start_a_new_turn() {
    for answer_first in [false, true] {
        let mut lab = Lab::new("ordinary", json!({}), true).await;
        let view = lab.waiting().await;
        let command = lab.answer(
            &view,
            "accept",
            Some(json!({"layout":"short","note":"synthetic public memo"})),
        );
        if answer_first {
            lab.live
                .control()
                .answer_question(&lab.caller, &command)
                .unwrap();
        }
        let private_before: Option<String> = Connection::open(&lab.db)
            .unwrap()
            .query_row(
                "SELECT answer_json FROM integration_question_answers",
                [],
                |r| r.get(0),
            )
            .ok();
        lab.clean_cancel().await;
        let sequence = lab.sequence();
        let late = lab.live.control().answer_question(&lab.caller, &command);
        if answer_first {
            assert!(!late.unwrap().continuation_required);
        } else {
            assert!(late.is_err());
        }
        assert_eq!(lab.sequence(), sequence);
        assert_eq!(lab.count("prompt_dispatch"), 1);
        assert_eq!(lab.count("QuestionConsumed"), 0);
        let private_after: Option<String> = Connection::open(&lab.db)
            .unwrap()
            .query_row(
                "SELECT answer_json FROM integration_question_answers",
                [],
                |r| r.get(0),
            )
            .ok();
        assert!(private_before == private_after);
        assert_eq!(
            lab.scalar("SELECT count(*) FROM integration_interaction_slots"),
            0
        );
        assert_eq!(
            lab.scalar("SELECT count(*) FROM integration_questions WHERE status='invalidated'"),
            1
        );
    }
}

#[tokio::test]
async fn independent_changed_logical_message_or_schema_never_inherits_the_committed_answer() {
    for mode in ["changed_logical", "changed_message", "changed_schema"] {
        let mut lab = Lab::new(mode, json!({}), true).await;
        let view = lab.waiting().await;
        lab.live
            .control()
            .answer_question(
                &lab.caller,
                &lab.answer(&view, "accept", Some(json!({"layout":"full","copies":2}))),
            )
            .unwrap();
        let next = lab.next();
        let _ = tokio::time::timeout(
            Duration::from_secs(45),
            lab.live.continue_operation(&lab.caller, &next),
        )
        .await
        .unwrap();
        assert_ne!(
            lab.api
                .snapshot(&lab.caller, &lab.operation)
                .unwrap()
                .operation
                .status,
            FlowStatus::Succeeded
        );
        assert_eq!(lab.durable_count("QuestionRequested"), 1);
        assert_eq!(lab.durable_count("QuestionAnswered"), 1);
        assert_eq!(lab.durable_count("QuestionConsumed"), 0);
        assert_eq!(
            lab.scalar("SELECT count(*) FROM integration_question_answers"),
            1
        );
        assert_eq!(
            lab.trace()
                .iter()
                .filter(|t| t["kind"] == "question_result" && t["pending"] == false)
                .count(),
            0
        );
        assert!(lab.trace().iter().any(|t| t["kind"] == "question_error"));
        acpflow::recovery::scan(&Store::open_read_only(&lab.db).unwrap()).unwrap();
    }
}

#[tokio::test]
async fn independent_unnegotiated_undeclared_sensitive_and_ambiguous_native_forms_collect_nothing()
{
    for mode in [
        "unnegotiated",
        "undeclared",
        "wrong_session",
        "url",
        "sensitive_schema",
        "duplicate_schema",
        "sensitive_source",
    ] {
        let input = if mode == "sensitive_source" {
            json!({"api_key":"ordinary-known-fixture-value"})
        } else {
            json!({})
        };
        let mut lab = Lab::new(mode, input, true).await;
        let outcome = tokio::time::timeout(Duration::from_secs(45), lab.live.drive_initial())
            .await
            .unwrap();
        if let Ok(outcome) = outcome {
            assert_ne!(outcome.status, FlowStatus::WaitingHuman);
        }
        assert_eq!(lab.scalar("SELECT count(*) FROM integration_questions"), 0);
        assert_eq!(
            lab.scalar("SELECT count(*) FROM integration_question_answers"),
            0
        );
        assert_eq!(
            lab.scalar("SELECT count(*) FROM integration_interaction_slots"),
            0
        );
        assert_eq!(lab.count("QuestionRequested"), 0);
        assert_eq!(lab.count("QuestionAnswered"), 0);
        let trace = lab.trace();
        if mode != "duplicate_schema" {
            let refusal = trace
                .iter()
                .find(|t| t["kind"] == "question_error")
                .unwrap();
            assert_eq!(refusal["has_data"], false);
            assert_eq!(
                refusal["code"],
                if mode == "unnegotiated" {
                    -32601
                } else {
                    -32602
                }
            );
        }
        assert!(
            !serde_json::to_string(&*lab.events.lock().unwrap())
                .unwrap()
                .contains("ordinary-known-fixture-value")
        );
    }
    let mut legacy = Lab::new("ordinary", json!({}), false).await;
    assert_eq!(
        legacy.live.drive_initial().await.unwrap().status,
        FlowStatus::Succeeded
    );
    let trace = legacy.trace();
    let init = trace.iter().find(|t| t["kind"] == "initialize").unwrap();
    assert_eq!(init["form"], false);
    assert!(init["replay"].is_null());
    assert_eq!(legacy.scalar("PRAGMA user_version"), 10);
    assert_eq!(
        legacy.scalar("SELECT count(*) FROM sqlite_master WHERE name='integration_questions'"),
        0
    );
}

#[tokio::test]
async fn independent_known_plain_answer_value_is_refused_before_persistence_then_corrected_submission_works()
 {
    let mut lab = Lab::new(
        "ordinary",
        json!({"api_key":"ordinary-known-fixture-value"}),
        true,
    )
    .await;
    let view = lab.waiting().await;
    let before = lab.sequence();
    assert!(
        lab.live
            .control()
            .answer_question(
                &lab.caller,
                &lab.answer(
                    &view,
                    "accept",
                    Some(json!({"layout":"full","note":"ordinary-known-fixture-value"}))
                )
            )
            .is_err()
    );
    assert_eq!(lab.sequence(), before);
    assert_eq!(
        lab.scalar("SELECT count(*) FROM integration_question_answers"),
        0
    );
    let pending = lab.api.questions(&lab.caller, &lab.operation).unwrap();
    assert_eq!(pending[0].status, "pending");
    lab.live
        .control()
        .answer_question(
            &lab.caller,
            &lab.answer(
                &view,
                "accept",
                Some(json!({"layout":"full","note":"synthetic public memo"})),
            ),
        )
        .unwrap();
    assert_eq!(lab.complete().await, FlowStatus::Succeeded);
    assert!(
        !serde_json::to_string(&*lab.events.lock().unwrap())
            .unwrap()
            .contains("ordinary-known-fixture-value")
    );
}

#[tokio::test]
async fn independent_runtime_process_rebuild_reuses_private_identity_not_old_rpc_or_session() {
    let mut lab = Lab::new("rebuild", json!({}), true).await;
    let view = lab.waiting().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let notice = lab.exit_notice.notified();
            if lab.exits.load(Ordering::Acquire) >= 1 {
                break;
            }
            notice.await;
        }
    })
    .await
    .unwrap();
    let source_before: String = Connection::open(&lab.db)
        .unwrap()
        .query_row("SELECT source_json FROM integration_questions", [], |r| {
            r.get(0)
        })
        .unwrap();
    lab.live
        .control()
        .answer_question(
            &lab.caller,
            &lab.answer(&view, "accept", Some(json!({"layout":"short"}))),
        )
        .unwrap();
    assert_eq!(lab.complete().await, FlowStatus::Succeeded);
    let trace = lab.trace();
    assert_eq!(
        trace.iter().filter(|t| t["kind"] == "initialize").count(),
        2
    );
    assert!(trace.iter().any(|t| t["kind"] == "resume_refused"));
    let sent = trace
        .iter()
        .filter(|t| t["kind"] == "question_sent")
        .collect::<Vec<_>>();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0]["sid"], sent[1]["sid"]);
    assert_eq!(sent[0]["logical"], sent[1]["logical"]);
    let source_after: String = Connection::open(&lab.db)
        .unwrap()
        .query_row("SELECT source_json FROM integration_questions", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(source_before == source_after);
    assert_eq!(
        lab.scalar("SELECT count(*) FROM integration_questions WHERE attempt=1 AND generation=1"),
        1
    );
    assert_eq!(lab.count("QuestionRequested"), 1);
    assert_eq!(lab.count("QuestionConsumed"), 1);
    assert_eq!(lab.count("prompt_dispatch"), 2);
    assert_eq!(lab.count("process_spawned"), 2);
    assert_eq!(
        lab.api
            .snapshot(&lab.caller, &lab.operation)
            .unwrap()
            .usage
            .turns,
        2
    );
    // The first ACK may race process exit; do not manufacture known usage here.
    acpflow::recovery::scan(&Store::open_read_only(&lab.db).unwrap()).unwrap();
}
