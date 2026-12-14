#![cfg(all(feature = "integration", feature = "test-hooks"))]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        acp,
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
    },
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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
    _temp: tempfile::TempDir,
    root: PathBuf,
    profile: PathBuf,
    revision: String,
}
fn lab() -> Lab {
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let private = root.join("owner");
    LaunchProfile::create_directory(&private).unwrap();
    let profile = private.join("profile.json");
    let python = std::env::var("PYTHON").unwrap_or_else(|_| "python".into());
    std::fs::write(root.join("peer.py"), PEER).unwrap();
    std::fs::write(root.join("answer.schema.json"),json!({"type":"object","properties":{"done":{"type":"boolean"}},"required":["done"],"additionalProperties":false}).to_string()).unwrap();
    let source = root.join("flow.json");
    std::fs::write(&source,json!({"acpflow_version":"1","flow":{"id":"outer-question","contract_version":"1","outputs":[{"name":"done","from":"nodes.finish.output.structured.done"}]},"runtimes":{"r":{"command":python,"args":[root.join("peer.py"),root.join("trace.jsonl")]}},"nodes":[{"id":"work","type":"agent","runtime":"r","input":{"template":"hello"},"output_contract":{"structured":"json_final","schema_ref":"answer.schema.json"}},{"id":"finish","type":"code","input":{"source":"nodes.work.output"},"code":"return {done:input.structured.done};","limits":{"timeout_ms":5000}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"n","from":"work","to":"finish"},{"id":"e","from":"finish","to":"end"}]}).to_string()).unwrap();
    let loaded = LoadedDefinition::load(&source).unwrap();
    let policy=QuestionPolicy::parse(br#"{"v":1,"nodes":{"work":{"choose":{"non_secret":true,"schema":{"type":"object","properties":{"format":{"type":"string","enum":["brief","full"]}},"required":["format"]}}}}}"#).unwrap();
    let catalog = LaunchProfile::provision_interactive(
        &profile,
        &root.join("state.db"),
        &[Registration {
            id: "demo",
            definition: &loaded,
            workspace: &root,
        }],
        &policy,
        Some(std::path::Path::new(env!(
            "CARGO_BIN_EXE_acpflow-code-worker"
        ))),
    )
    .unwrap();
    Lab {
        _temp: temp,
        root,
        profile,
        revision: catalog[0].revision.clone(),
    }
}
type Reader = BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>;
type Writer = tokio::io::WriteHalf<tokio::io::DuplexStream>;
async fn send(w: &mut Writer, value: Value) {
    w.write_all(format!("{value}\n").as_bytes()).await.unwrap();
}
async fn line(r: &mut Reader) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut s = String::new();
        assert!(r.read_line(&mut s).await.unwrap() > 0);
        serde_json::from_str(&s).unwrap()
    })
    .await
    .unwrap()
}
async fn response(r: &mut Reader, id: u32) -> (Value, Vec<Value>) {
    let mut notes = Vec::new();
    loop {
        let v = line(r).await;
        if v["id"] == id {
            return (v, notes);
        }
        notes.push(v);
    }
}
async fn connect(
    lab: &Lab,
) -> (
    Reader,
    Writer,
    tokio::task::JoinHandle<acpflow::integration::wire::Disconnect>,
    String,
) {
    let (client, server) = tokio::io::duplex(1024 * 1024);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(acp::serve(LaunchProfile::open(&lab.profile).unwrap(), r, w));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    send(&mut w,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{"elicitation":{"form":{}}},"_meta":{"acpflow/integration":{"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"interactions":true}}}})).await;
    assert_eq!(
        response(&mut r, 1).await.0["result"]["_meta"]["acpflow/integration"]["interactions"],
        true
    );
    send(&mut w,json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"ignored","mcpServers":[]}})).await;
    let sid = response(&mut r, 2).await.0["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_owned();
    (r, w, task, sid)
}
fn prompt(id: u32, sid: &str, command: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"session/prompt","params":{"sessionId":sid,"prompt":[{"type":"text","text":command.to_string()}]}})
}
async fn start(lab: &Lab, r: &mut Reader, w: &mut Writer, sid: &str) -> Value {
    send(w,prompt(3,sid,json!({"v":1,"action":"start","workflow":"demo","revision":lab.revision,"input":{},"idempotencyKey":"one"}))).await;
    let (start, notes) = response(r, 3).await;
    assert!(start.get("result").is_some());
    if let Some(q) = notes
        .into_iter()
        .find(|v| v["method"] == "elicitation/create")
    {
        return q;
    }
    loop {
        let q = line(r).await;
        if q["method"] == "elicitation/create" {
            return q;
        }
    }
}
fn current_snapshot<'a>(note: &'a Value, sid: &str, operation: &Value) -> Option<&'a Value> {
    let view = &note["params"]["_meta"]["acpflow/integration"];
    let snapshot = &view["snapshot"];
    (note["method"] == "_acpflow/view"
        && note["params"]["sessionId"] == sid
        && view["v"] == 1
        && view["kind"] == "current"
        && operation.is_string()
        && &snapshot["operation"]["operationId"] == operation)
        .then_some(snapshot)
}
fn prompts(lab: &Lab) -> usize {
    std::fs::read_to_string(lab.root.join("trace.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| serde_json::from_str::<Value>(l).unwrap()["kind"] == "prompt")
        .count()
}
#[tokio::test]
async fn actual_outer_native_outcomes_record_once_then_require_explicit_continue() {
    for outcome in ["accept", "decline", "cancel"] {
        let lab = lab();
        let (mut r, mut w, task, sid) = connect(&lab).await;
        let question = start(&lab, &mut r, &mut w, &sid).await;
        let binding = &question["params"]["_meta"]["acpflow/integration"];
        assert_eq!(binding["kind"], "question");
        assert_eq!(binding["authorizationScope"]["grants"], false);
        let mut result = json!({"action":outcome});
        if outcome == "accept" {
            result["content"] = json!({"format":"brief"});
        }
        send(
            &mut w,
            json!({"jsonrpc":"2.0","id":question["id"],"result":result}),
        )
        .await;
        let snapshot = loop {
            let note = line(&mut r).await;
            if let Some(snapshot) = current_snapshot(&note, &sid, &binding["operationId"])
                && snapshot["questions"][0]["status"] == "answered"
            {
                break snapshot.clone();
            }
        };
        assert_eq!(snapshot["continuationRequired"], true);
        assert_eq!(prompts(&lab), 1);
        let mut answer = json!({"v":1,"action":"answer_question","operationId":binding["operationId"],"controllerEpoch":binding["controllerEpoch"],"requestId":binding["requestId"],"generation":binding["generation"],"outcome":outcome});
        if outcome == "accept" {
            answer["data"] = json!({"format":"brief"});
        }
        send(&mut w,json!({"jsonrpc":"2.0","id":4,"method":"_acpflow/answer","params":{"sessionId":sid,"request":answer}})).await;
        let receipt = response(&mut r, 4).await.0;
        assert_eq!(receipt["result"]["outcome"], outcome);
        assert_eq!(receipt["result"]["continuationRequired"], true);
        assert_eq!(prompts(&lab), 1);
        send(&mut w,prompt(5,&sid,json!({"v":1,"action":"continue","operationId":binding["operationId"],"controllerEpoch":binding["controllerEpoch"]}))).await;
        let (done, notes) = response(&mut r, 5).await;
        assert!(done.get("result").is_some());
        let final_view = notes
            .iter()
            .filter_map(|v| current_snapshot(v, &sid, &binding["operationId"]))
            .find(|v| v["operation"]["status"] == "succeeded")
            .unwrap();
        assert_eq!(final_view["output"]["structured"]["done"], true);
        assert_eq!(final_view["usage"]["turns"], 2);
        assert_eq!(prompts(&lab), 2);
        w.shutdown().await.unwrap();
        assert_eq!(
            task.await.unwrap(),
            acpflow::integration::wire::Disconnect::Eof
        );
    }
}
