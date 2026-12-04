#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, Integration},
        live::LiveController,
        question::QuestionPolicy,
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::sync::Arc;
const PEER: &str = r#"
import json,sys,uuid,os
trace=sys.argv[1]
active=None
pending={}
def emit(v): print(json.dumps(v),flush=True)
def record(v):
 with open(trace,'a',encoding='utf-8') as f: f.write(json.dumps(v)+'\n')
def response(i,result): emit({'jsonrpc':'2.0','id':i,'result':result})
def done(reason,usage):
 global active
 response(active,{'stopReason':reason,'usage':usage}); active=None
for line in sys.stdin:
 m=json.loads(line); method=m.get('method'); p=m.get('params',{}); i=m.get('id')
 if method=='initialize':
  assert p['clientCapabilities']['elicitation']['form']=={}
  assert p['_meta']['acpflow/integration']['questionReplay'] is True
  response(i,{'protocolVersion':1,'agentCapabilities':{},'_meta':{'acpflow/integration':{'v':1,'questionReplay':True}}})
 elif method=='session/new': response(i,{'sessionId':'inner-one','modes':None})
 elif method=='session/resume': response(i,{})
 elif method=='session/prompt':
  active=i; q='question-'+str(uuid.uuid4());pending[q]=p['sessionId'];record({'kind':'prompt','pid':os.getpid(),'rpc':q})
  emit({'jsonrpc':'2.0','id':q,'method':'elicitation/create','params':{'mode':'form','sessionId':p['sessionId'],'message':'Choose report format','requestedSchema':{'type':'object','properties':{'format':{'type':'string','enum':['brief','full']}},'required':['format']},'_meta':{'acpflow/integration':{'v':1,'questionId':'choose','logicalId':'report-format'}}}})
 elif method=='session/cancel':
  record({'kind':'cancel','pid':os.getpid()});done('cancelled',{'inputTokens':3,'outputTokens':4,'totalTokens':7})
 elif i in pending:
  sid=pending.pop(i)
  if 'error' in m: record({'kind':'refused','code':m['error']['code']});done('refusal',{'inputTokens':5,'outputTokens':7,'totalTokens':12});continue
  r=m['result'];paused=r.get('_meta',{}).get('acpflow/integration',{}).get('pending') is True
  record({'kind':'reply','action':r['action'],'pending':paused,'matched':r.get('content')=={'format':'brief'}})
  if not paused:
   emit({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':sid,'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'```json\n{"done":true}\n```'}}}})
   done('end_turn',{'inputTokens':5,'outputTokens':7,'totalTokens':12})
"#;
struct Lab {
    root: tempfile::TempDir,
    api: Integration,
    caller: Caller,
    live: LiveController,
    op: String,
}
fn req(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
fn lab() -> Lab {
    let root = tempfile::tempdir().unwrap();
    let path = dunce::canonicalize(root.path()).unwrap();
    let peer = path.join("peer.py");
    std::fs::write(&peer, PEER).unwrap();
    let trace = path.join("trace.jsonl");
    let python = std::env::var("PYTHON").unwrap_or_else(|_| "python".into());
    let document = json!({"acpflow_version":"1","flow":{"id":"native-question","contract_version":"1","outputs":[{"name":"done","from":"nodes.finish.output.structured.done"}]},"runtimes":{"r":{"command":python,"args":[peer,trace]}},"nodes":[{"id":"work","type":"agent","runtime":"r","input":{"template":"hello"},"output_contract":{"structured":"json_final","schema_ref":"answer.schema.json"}},{"id":"finish","type":"code","input":{"source":"nodes.work.output"},"code":"return {done: input.structured.done};","limits":{"timeout_ms":5000}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"c","from":"work","to":"finish"},{"id":"e","from":"finish","to":"end"}]});
    std::fs::write(path.join("answer.schema.json"),json!({"type":"object","properties":{"done":{"type":"boolean"}},"required":["done"],"additionalProperties":false}).to_string()).unwrap();
    let file = path.join("flow.json");
    std::fs::write(&file, document.to_string()).unwrap();
    let def = LoadedDefinition::load(&file).unwrap();
    let mut store = Store::open(&path.join("state.db")).unwrap();
    store.enable_integration().unwrap();
    store.enable_integration_questions().unwrap();
    let mut api = Integration::setup(store).unwrap();
    let policy=QuestionPolicy::parse(br#"{"v":1,"nodes":{"work":{"choose":{"non_secret":true,"schema":{"type":"object","properties":{"format":{"type":"string","enum":["brief","full"]}},"required":["format"]}}}}}"#).unwrap();
    let rev = api
        .register_interactive_workflow("question", &def, &path, &policy)
        .unwrap();
    let (p, c) = api.create_principal().unwrap();
    api.allow_workflow(&p, "question", &rev).unwrap();
    let caller = api.authenticate(&p, &c).unwrap();
    let receipt=api.start(&caller,&req(json!({"v":1,"action":"start","workflow":"question","revision":rev,"input":{},"idempotencyKey":"one"}))).unwrap();
    let op = receipt.view.operation_id;
    let live = receipt
        .controller
        .unwrap()
        .into_live(
            &caller,
            Arc::new(|_| Ok(())),
            Some(std::path::Path::new(env!(
                "CARGO_BIN_EXE_acpflow-code-worker"
            ))),
        )
        .unwrap();
    Lab {
        root,
        api,
        caller,
        live,
        op,
    }
}
fn answer(lab: &Lab, id: &str, generation: u32, outcome: &str) -> Request {
    let mut v = json!({"v":1,"action":"answer_question","operationId":lab.op,"controllerEpoch":1,"requestId":id,"generation":generation,"outcome":outcome});
    if outcome == "accept" {
        v["data"] = json!({"format":"brief"});
    }
    req(v)
}
#[tokio::test]
async fn actual_inner_form_pauses_answers_and_continues_into_code_once() {
    let mut lab = lab();
    assert_eq!(
        lab.live.drive_initial().await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    let q = lab.api.questions(&lab.caller, &lab.op).unwrap().remove(0);
    let command = answer(&lab, &q.request_id, q.generation, "accept");
    let control = lab.live.control();
    let receipt = control.answer_question(&lab.caller, &command).unwrap();
    assert!(receipt.has_data && receipt.continuation_required);
    let db = lab.root.path().join("state.db");
    let before = Store::open_read_only(&db)
        .unwrap()
        .latest_sequence()
        .unwrap();
    control.answer_question(&lab.caller, &command).unwrap();
    assert_eq!(
        Store::open_read_only(&db)
            .unwrap()
            .latest_sequence()
            .unwrap(),
        before
    );
    let flow = lab.api.inspect(&lab.caller, &lab.op).unwrap().flow_id;
    assert_eq!(
        Store::open_read_only(&db)
            .unwrap()
            .flow_metering(&flow)
            .unwrap()
            .turns,
        1
    );
    let result = lab
        .live
        .continue_operation(
            &lab.caller,
            &req(json!({"v":1,"action":"continue","operationId":lab.op,"controllerEpoch":1})),
        )
        .await
        .unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
    let store = Store::open_read_only(&db).unwrap();
    let usage = store.flow_metering(&flow).unwrap();
    assert_eq!(usage.turns, 2);
    assert_eq!(usage.input_tokens.known_sum, 8);
    assert_eq!(usage.output_tokens.known_sum, 11);
    let events = store.events(Some(&flow)).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "QuestionConsumed")
            .count(),
        1
    );
    let trace = std::fs::read_to_string(lab.root.path().join("trace.jsonl")).unwrap();
    let rows = trace
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let prompts = rows
        .iter()
        .filter(|v| v["kind"] == "prompt")
        .collect::<Vec<_>>();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0]["pid"], prompts[1]["pid"]);
    assert_ne!(prompts[0]["rpc"], prompts[1]["rpc"]);
    assert!(
        rows.iter()
            .any(|r| r["kind"] == "reply" && r["pending"] == true)
    );
    assert!(
        rows.iter()
            .any(|r| r["kind"] == "reply" && r["matched"] == true)
    );
    assert_eq!(result.output.unwrap().structured["done"], true);
}
#[tokio::test]
async fn explicit_question_cancel_is_not_flow_cancellation() {
    let mut lab = lab();
    lab.live.drive_initial().await.unwrap();
    let q = lab.api.questions(&lab.caller, &lab.op).unwrap().remove(0);
    lab.live
        .control()
        .answer_question(
            &lab.caller,
            &answer(&lab, &q.request_id, q.generation, "cancel"),
        )
        .unwrap();
    let result = lab
        .live
        .continue_operation(
            &lab.caller,
            &req(json!({"v":1,"action":"continue","operationId":lab.op,"controllerEpoch":1})),
        )
        .await
        .unwrap();
    assert_eq!(result.status, FlowStatus::Succeeded);
}
