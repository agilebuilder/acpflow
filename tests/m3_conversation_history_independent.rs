#![cfg(all(feature = "integration", feature = "test-hooks"))]
//! Independent B3b1 trusted conversation tests; native load is deliberately absent.
use acpflow::{
    Error,
    definition::LoadedDefinition,
    event::Event,
    integration::{
        conversation::{Conversation, ConversationError, ConversationHistory, RetentionPolicy},
        facade::{Caller, Credential, Integration, StartReceipt},
        request::Request,
    },
    state::FlowStatus,
    store::Store,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    time::Duration,
};

const PEER: &str = r#"
import json,sys
sid='independent-history-inner'
prompt=None
turn=0
schema={'type':'object','properties':{'choice':{'type':'string'}},'required':['choice']}
def send(v):print(json.dumps(v,separators=(',',':')),flush=True)
def result(i,r):send({'jsonrpc':'2.0','id':i,'result':r})
for raw in sys.stdin:
 f=json.loads(raw);m=f.get('method');i=f.get('id')
 if m=='initialize':result(i,{'protocolVersion':1,'agentCapabilities':{},'_meta':{'acpflow/integration':{'v':1,'questionReplay':True}}})
 elif m=='session/new':result(i,{'sessionId':sid})
 elif m=='session/prompt':
  prompt=i;turn+=1
  send({'jsonrpc':'2.0','id':'question-'+str(turn),'method':'elicitation/create','params':{'mode':'form','sessionId':sid,'message':'Independent source, not a submitted answer.','requestedSchema':schema,'_meta':{'acpflow/integration':{'v':1,'questionId':'choice','logicalId':'same-choice'}}}})
 elif m=='session/cancel':
  if prompt is not None:result(prompt,{'stopReason':'cancelled','usage':{'inputTokens':2,'outputTokens':3,'totalTokens':5}});prompt=None
 elif m is None and str(i).startswith('question-'):
  r=f.get('result',{})
  if not r.get('_meta',{}).get('acpflow/integration',{}).get('pending'):
   send({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':sid,'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'Independent non-value result.'}}}})
   result(prompt,{'stopReason':'end_turn','usage':{'inputTokens':2,'outputTokens':3,'totalTokens':5}})
"#;
fn command(v: Value) -> Request {
    Request::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(45), f)
        .await
        .expect("bounded real Engine progress")
}
struct Lab {
    _temp: tempfile::TempDir,
    _root: PathBuf,
    db: PathBuf,
    api: Integration,
    caller: Caller,
    principal: String,
    credential: Credential,
    revision: String,
    legacy_events: String,
    legacy_definition: String,
    ddl: String,
}
impl Lab {
    fn new(mode: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let db = root.join("engine.db");
        let mut nodes = json!([{"id":"finish","type":"code","input":{"source":"flow.input"},"code":"return {ok: true};","limits":{"timeout_ms":5000}}]);
        let mut runtimes = json!({});
        let edges = match mode {
            "approval" => {
                nodes.as_array_mut().unwrap().push(json!({"id":"gate","type":"approval","input":{"template":"Independent business decision"},"approve_edge":"yes","reject_edge":"no"}));
                json!([{"id":"s","from":"start","to":"gate"},{"id":"yes","from":"gate","to":"finish"},{"id":"no","from":"gate","to":"finish"},{"id":"e","from":"finish","to":"end"}])
            }
            "question" => {
                let peer = root.join("peer.py");
                std::fs::write(&peer, PEER).unwrap();
                let python = std::env::var_os("PYTHON")
                    .expect("explicit existing Python3 executable required");
                runtimes = json!({"peer":{"command":PathBuf::from(python),"args":["-u",peer]}});
                nodes.as_array_mut().unwrap().push(json!({"id":"worker","type":"agent","runtime":"peer","input":{"template":"Independent conversation Runtime"},"output_contract":{"structured":"none"},"limits":{"timeout":"30s"}}));
                json!([{"id":"s","from":"start","to":"worker"},{"id":"n","from":"worker","to":"finish"},{"id":"e","from":"finish","to":"end"}])
            }
            _ => {
                json!([{"id":"s","from":"start","to":"finish"},{"id":"e","from":"finish","to":"end"}])
            }
        };
        let path = root.join("flow.json");
        std::fs::write(&path,json!({"acpflow_version":"1","flow":{"id":"independent-history","contract_version":"1","outputs":[{"name":"ok","from":"nodes.finish.output.structured.ok"}]},"runtimes":runtimes,"nodes":nodes,"edges":edges}).to_string()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow(
                "legacy-original",
                &definition,
                &json!({"untouched":"old frozen input"}),
                &root,
            )
            .unwrap();
        let legacy_events =
            serde_json::to_string(&store.events(Some("legacy-original")).unwrap()).unwrap();
        drop(store);
        let connection =
            Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let legacy_definition = connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id='legacy-original'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(connection);
        let mut store = Store::open(&db).unwrap();
        store.enable_integration().unwrap();
        if mode == "question" {
            store.enable_integration_questions().unwrap();
        }
        let mut api = Integration::setup(store).unwrap();
        let revision = match mode {
            "approval" => api
                .register_approval_workflow("history", &definition, &root)
                .unwrap(),
            "question" => {
                let policy=acpflow::integration::question::QuestionPolicy::parse(&serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{"choice":{"non_secret":true,"schema":{"type":"object","properties":{"choice":{"type":"string"}},"required":["choice"]}}}}})).unwrap()).unwrap();
                api.register_interactive_workflow("history", &definition, &root, &policy)
                    .unwrap()
            }
            _ => api
                .register_workflow("history", &definition, &root)
                .unwrap(),
        };
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "history", &revision)
            .unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let ddl = Self::ddl_at(&db);
        Self {
            _temp: temp,
            _root: root,
            db,
            api,
            caller,
            principal,
            credential,
            revision,
            legacy_events,
            legacy_definition,
            ddl,
        }
    }
    fn read(&self) -> Connection {
        Connection::open_with_flags(&self.db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }
    fn events(&self) -> Vec<Event> {
        Store::open_read_only(&self.db)
            .unwrap()
            .events(None)
            .unwrap()
    }
    fn count(&self, kind: &str) -> usize {
        self.events().iter().filter(|e| e.kind == kind).count()
    }
    fn ddl_at(db: &Path) -> String {
        let c = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut s = c
            .prepare(
                "SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name",
            )
            .unwrap();
        serde_json::to_string(
            &s.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        )
        .unwrap()
    }
    fn unchanged_legacy(&self) {
        let s = Store::open_read_only(&self.db).unwrap();
        assert_eq!(
            serde_json::to_string(&s.events(Some("legacy-original")).unwrap()).unwrap(),
            self.legacy_events
        );
        let now: String = self
            .read()
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id='legacy-original'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(now, self.legacy_definition);
        assert_eq!(Self::ddl_at(&self.db), self.ddl);
    }
    fn start_request(&self, key: &str, input: Value) -> Request {
        command(
            json!({"v":1,"action":"start","workflow":"history","revision":self.revision,"input":input,"idempotencyKey":key}),
        )
    }
    fn start(&mut self, context: &Conversation, key: &str, input: Value) -> StartReceipt {
        let req = self.start_request(key, input);
        self.api
            .start_in_conversation(&self.caller, context, &req)
            .unwrap()
    }
    async fn drive(&self, receipt: &mut StartReceipt) {
        let outcome = bounded(receipt.controller.as_mut().unwrap().drive(
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        ))
        .await
        .unwrap();
        assert_eq!(outcome.status, FlowStatus::Succeeded);
    }
    fn history(&self, context: &Conversation) -> ConversationHistory {
        self.api
            .conversation_history(&self.caller, context)
            .unwrap()
    }
}
fn texts(h: &ConversationHistory) -> Vec<Value> {
    h.items
        .iter()
        .filter_map(|i| {
            i.notification
                .pointer("/update/content/text")
                .and_then(Value::as_str)
                .map(|s| serde_json::from_str(s).unwrap())
        })
        .collect()
}

// An independently written wire Oracle: emit sorted object keys directly to
// bytes, retaining array order and standard JSON scalar escaping. It does not
// call the production canonical serializer or change any expected content.
fn independent_wire_json(value: &Value, bytes: &mut Vec<u8>) {
    match value {
        Value::Object(fields) => {
            bytes.push(b'{');
            let mut keys = fields.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                bytes.extend(serde_json::to_vec(key).unwrap());
                bytes.push(b':');
                independent_wire_json(&fields[key], bytes);
            }
            bytes.push(b'}');
        }
        Value::Array(values) => {
            bytes.push(b'[');
            for (index, element) in values.iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                independent_wire_json(element, bytes);
            }
            bytes.push(b']');
        }
        scalar => bytes.extend(serde_json::to_vec(scalar).unwrap()),
    }
}

#[tokio::test]
async fn independent_canonical_sources_privacy_identity_only_marker_and_legacy_bytes() {
    let mut lab = Lab::new("code");
    let context = lab.api.new_conversation(&lab.caller).unwrap();
    let before = lab.events().len();
    assert!(lab.history(&context).items.is_empty());
    assert_eq!(lab.events().len(), before);
    let mut receipt=lab.start(&context,"one",json!({"visible":"ordinary value","api_key":"known-private-input-value","echo":"known-private-input-value","text":"never show raw text"}));
    let marker = lab
        .events()
        .into_iter()
        .find(|e| e.kind == "IntegrationConversationBound")
        .unwrap();
    let allowed = [
        "version",
        "operation_id",
        "revision",
        "principal_id",
        "caller_session",
        "origin_session",
        "conversation_id",
        "conversation_version",
        "sanitizer_version",
        "history_items",
        "history_bytes",
    ];
    assert_eq!(marker.payload.as_object().unwrap().len(), allowed.len());
    for key in marker.payload.as_object().unwrap().keys() {
        assert!(allowed.contains(&key.as_str()));
    }
    assert!(!marker.payload.to_string().contains("ordinary value"));
    assert!(marker.payload.get("safe_input").is_none());
    let admission = lab.events();
    let bound = admission
        .iter()
        .find(|e| e.kind == "IntegrationOperationBound")
        .unwrap();
    let projected = admission
        .iter()
        .find(|e| e.kind == "IntegrationProjectionFrozen")
        .unwrap();
    assert_eq!(projected.seq, bound.seq + 1);
    assert_eq!(marker.seq, projected.seq + 1);
    lab.drive(&mut receipt).await;
    let source = lab.events();
    let before_read = serde_json::to_string(&source).unwrap();
    let history = lab.history(&context);
    assert!(history.complete);
    assert_eq!(history.require_complete().unwrap().len(), 4);
    let kinds: Vec<_> = history
        .items
        .iter()
        .map(|i| i.notification["update"]["sessionUpdate"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "user_message_chunk",
            "tool_call",
            "tool_call_update",
            "agent_message_chunk"
        ]
    );
    for item in &history.items {
        let e = source.iter().find(|e| e.event_id == item.event_id).unwrap();
        assert_eq!(item.seq, e.seq.to_string());
        assert_eq!(item.flow_id, e.flow_instance_id);
        assert_eq!(item.operation_id, receipt.view.operation_id);
        assert_eq!(item.ordinal, 0);
        assert_eq!(item.notification["sessionId"], context.id());
        assert_eq!(
            item.notification["update"]["_meta"]["acpflow/integration"]["eventId"],
            item.event_id
        );
        let mut independent = Vec::new();
        independent_wire_json(
            &json!({"jsonrpc":"2.0","method":"session/update","params":item.notification}),
            &mut independent,
        );
        independent.push(b'\n');
        assert_eq!(item.encoded_bytes().unwrap(), independent);
    }
    let messages = texts(&history);
    assert_eq!(messages[0]["input"]["visible"], "ordinary value");
    assert_eq!(messages[0]["input"]["api_key"], "[REDACTED]");
    assert_eq!(messages[0]["input"]["echo"], "[REDACTED]");
    assert_eq!(messages[0]["input"]["text"], "[REDACTED]");
    assert_eq!(messages.last().unwrap()["status"], "succeeded");
    assert!(
        !serde_json::to_string(&history)
            .unwrap()
            .contains("known-private-input-value")
    );
    for _ in 0..3 {
        assert_eq!(
            serde_json::to_string(&lab.history(&context)).unwrap(),
            serde_json::to_string(&history).unwrap()
        );
    }
    assert_eq!(serde_json::to_string(&lab.events()).unwrap(), before_read);
    lab.unchanged_legacy();
}

#[tokio::test]
async fn independent_new_caller_keeps_stable_conversation_and_key_replay_never_rebinds() {
    let mut lab = Lab::new("code");
    let original = lab.api.new_conversation(&lab.caller).unwrap();
    let req = lab.start_request("shared-key", json!({"n":1}));
    let mut first = lab
        .api
        .start_in_conversation(&lab.caller, &original, &req)
        .unwrap();
    lab.drive(&mut first).await;
    let old = lab.history(&original);
    let before = lab.events().len();
    let mut fresh = Integration::open(&lab.db).unwrap();
    let caller = fresh.authenticate(&lab.principal, &lab.credential).unwrap();
    let loaded = fresh.load_conversation(&caller, original.id()).unwrap();
    assert_eq!(loaded.id(), original.id());
    assert!(fresh.conversation_history(&caller, &original).is_err());
    let h = fresh.conversation_history(&caller, &loaded).unwrap();
    assert_eq!(
        serde_json::to_string(&h.items).unwrap(),
        serde_json::to_string(&old.items).unwrap()
    );
    assert_eq!(lab.events().len(), before);
    let other = fresh.new_conversation(&caller).unwrap();
    assert_ne!(other.id(), loaded.id());
    let replay = fresh.start_in_conversation(&caller, &other, &req).unwrap();
    assert_eq!(replay.view.operation_id, first.view.operation_id);
    assert!(replay.controller.is_none());
    assert!(
        fresh
            .conversation_operations(&caller, &other)
            .unwrap()
            .is_empty()
    );
    assert_eq!(lab.count("IntegrationConversationBound"), 1);
    assert_eq!(lab.events().len(), before);
    let conflict = lab.start_request("shared-key", json!({"n":2}));
    assert!(
        fresh
            .start_in_conversation(&caller, &other, &conflict)
            .is_err()
    );
    let second_req = lab.start_request("genuine-new", json!({"n":3}));
    let mut second = fresh
        .start_in_conversation(&caller, &loaded, &second_req)
        .unwrap();
    lab.drive(&mut second).await;
    let history = fresh.conversation_history(&caller, &loaded).unwrap();
    assert_eq!(history.items.len(), 8);
    assert_eq!(
        history
            .items
            .iter()
            .filter(|i| i.notification["update"]["sessionUpdate"] == "user_message_chunk")
            .count(),
        2
    );
    assert!(
        history
            .items
            .windows(2)
            .all(|p| p[0].seq.parse::<i64>().unwrap() < p[1].seq.parse::<i64>().unwrap())
    );
    let (principal, credential) = fresh.create_principal().unwrap();
    fresh
        .allow_workflow(&principal, "history", &lab.revision)
        .unwrap();
    let foreign = fresh.authenticate(&principal, &credential).unwrap();
    assert!(fresh.load_conversation(&foreign, loaded.id()).is_err());
    assert!(fresh.conversation_history(&foreign, &loaded).is_err());
    fresh.revoke_principal(&lab.principal).unwrap();
    assert!(fresh.conversation_history(&caller, &loaded).is_err());
    lab.unchanged_legacy();
}

#[test]
fn independent_concurrent_loaded_callers_admit_only_one_genuine_key() {
    let lab = Lab::new("code");
    let origin = lab.api.new_conversation(&lab.caller).unwrap();
    let barrier = Arc::new(Barrier::new(3));
    let mut threads = vec![];
    for key in ["race-a", "race-b"] {
        let mut api = Integration::open(&lab.db).unwrap();
        let caller = api.authenticate(&lab.principal, &lab.credential).unwrap();
        let context = api.load_conversation(&caller, origin.id()).unwrap();
        let request = lab.start_request(key, json!({}));
        let ready = barrier.clone();
        threads.push(std::thread::spawn(move || {
            ready.wait();
            let result = api.start_in_conversation(&caller, &context, &request);
            let won = result.as_ref().is_ok_and(|r| r.controller.is_some());
            (won, result)
        }));
    }
    barrier.wait();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.0).count(), 1);
    assert_eq!(results.iter().filter(|r| r.1.is_err()).count(), 1);
    assert_eq!(lab.count("IntegrationConversationBound"), 1);
    assert_eq!(lab.count("IntegrationOperationBound"), 1);
    assert_eq!(lab.count("prompt_dispatch"), 0);
    assert_eq!(
        lab.api
            .conversation_operations(&lab.caller, &origin)
            .unwrap()
            .len(),
        1
    );
    lab.unchanged_legacy();
}

#[tokio::test]
async fn independent_real_retention_uses_frozen_suffix_without_touching_source() {
    for (items, bytes) in [(3, 8 * 1024 * 1024), (1024, 1400), (1024, 1)] {
        let mut lab = Lab::new("code");
        let context = lab
            .api
            .new_conversation_with_retention(
                &lab.caller,
                RetentionPolicy::new(items, bytes).unwrap(),
            )
            .unwrap();
        let mut r = lab.start(&context, "retained", json!({"value":1}));
        lab.drive(&mut r).await;
        let before = serde_json::to_string(&lab.events()).unwrap();
        let history = lab.history(&context);
        assert!(!history.complete);
        assert!(matches!(
            history.require_complete(),
            Err(ConversationError::HistoryUnavailable)
        ));
        assert!(history.items.len() <= usize::from(items));
        let actual_bytes: usize = history
            .items
            .iter()
            .map(|i| i.encoded_bytes().unwrap().len())
            .sum();
        assert!(actual_bytes as u64 <= bytes);
        let floor = history.excluded_through[&r.view.operation_id]
            .parse::<i64>()
            .unwrap();
        let source = lab.events();
        assert!(
            source
                .iter()
                .any(|e| e.seq == floor && e.flow_instance_id == r.view.flow_id)
        );
        assert!(
            history
                .items
                .iter()
                .all(|i| i.seq.parse::<i64>().unwrap() > floor)
        );
        if items == 3 {
            assert_eq!(history.items.len(), 3);
            assert_eq!(
                source.iter().find(|e| e.seq == floor).unwrap().kind,
                "IntegrationConversationBound"
            );
        }
        if bytes == 1 {
            assert!(history.items.is_empty());
            assert_eq!(
                source.iter().find(|e| e.seq == floor).unwrap().kind,
                "FlowOutputsEvaluated"
            );
        }
        let mut api = Integration::open(&lab.db).unwrap();
        let caller = api.authenticate(&lab.principal, &lab.credential).unwrap();
        let loaded = api.load_conversation(&caller, context.id()).unwrap();
        let again = api.conversation_history(&caller, &loaded).unwrap();
        assert_eq!(history.excluded_through, again.excluded_through);
        assert_eq!(
            serde_json::to_string(&history.items).unwrap(),
            serde_json::to_string(&again.items).unwrap()
        );
        assert_eq!(before, serde_json::to_string(&lab.events()).unwrap());
        assert!(
            lab.api
                .new_conversation_with_retention(
                    &lab.caller,
                    RetentionPolicy::new(2, 1024).unwrap()
                )
                .is_err()
        );
        lab.unchanged_legacy();
    }
    assert!(RetentionPolicy::new(0, 1).is_err());
    assert!(RetentionPolicy::new(1025, 1).is_err());
    assert!(RetentionPolicy::new(1, 0).is_err());
}

#[tokio::test]
async fn independent_continue_records_acceptance_once_but_not_pending_refusal_or_terminal_cleanup()
{
    for cancel in [false, true] {
        let mut lab = Lab::new("approval");
        let context = lab.api.new_conversation(&lab.caller).unwrap();
        let receipt = lab.start(&context, "approval", json!({}));
        let op = receipt.view.operation_id.clone();
        let mut live = receipt
            .controller
            .unwrap()
            .into_live(
                &lab.caller,
                Arc::new(|_| Ok(())),
                Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
            )
            .unwrap();
        assert_eq!(
            bounded(live.drive_initial()).await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let next = command(json!({"v":1,"action":"continue","operationId":op,"controllerEpoch":1}));
        assert!(live.continue_operation(&lab.caller, &next).await.is_err());
        assert_eq!(lab.count("IntegrationContinueAccepted"), 0);
        if cancel {
            live.control()
                .cancel(
                    &lab.caller,
                    &command(json!({"v":1,"action":"cancel","operationId":op,"controllerEpoch":1})),
                )
                .unwrap();
            assert_eq!(
                bounded(live.continue_operation(&lab.caller, &next))
                    .await
                    .unwrap()
                    .status,
                FlowStatus::Cancelled
            );
            assert_eq!(lab.count("IntegrationContinueAccepted"), 0);
        } else {
            let p = lab.api.approvals(&lab.caller, &op).unwrap().remove(0);
            live.control().decide(&lab.caller,&command(json!({"v":1,"action":"decide","operationId":op,"controllerEpoch":1,"requestId":p.request_id,"generation":p.generation,"decision":"approve"}))).unwrap();
            assert_eq!(
                bounded(live.continue_operation(&lab.caller, &next))
                    .await
                    .unwrap()
                    .status,
                FlowStatus::Succeeded
            );
            assert_eq!(lab.count("IntegrationContinueAccepted"), 1);
            let h = lab.history(&context);
            assert_eq!(
                texts(&h)
                    .iter()
                    .filter(|v| v["action"] == "continue")
                    .count(),
                1
            );
            let before = lab.events().len();
            assert_eq!(
                bounded(live.continue_operation(&lab.caller, &next))
                    .await
                    .unwrap()
                    .status,
                FlowStatus::Succeeded
            );
            assert_eq!(lab.events().len(), before);
        }
        lab.unchanged_legacy();
    }
}

#[tokio::test]
async fn independent_actual_question_answer_never_becomes_conversation_data_or_usage() {
    let mut lab = Lab::new("question");
    let context = lab.api.new_conversation(&lab.caller).unwrap();
    let receipt = lab.start(
        &context,
        "question",
        json!({"api_key":"known-original-private-input"}),
    );
    let op = receipt.view.operation_id.clone();
    let mut live = receipt
        .controller
        .unwrap()
        .into_live(
            &lab.caller,
            Arc::new(|_| Ok(())),
            Some(Path::new(env!("CARGO_BIN_EXE_acpflow-code-worker"))),
        )
        .unwrap();
    assert_eq!(
        bounded(live.drive_initial()).await.unwrap().status,
        FlowStatus::WaitingHuman
    );
    let q = lab.api.questions(&lab.caller, &op).unwrap().remove(0);
    let answer = command(
        json!({"v":1,"action":"answer_question","operationId":op,"controllerEpoch":1,"requestId":q.request_id,"generation":q.generation,"outcome":"accept","data":{"choice":"independent-private-answer-value"}}),
    );
    live.control()
        .answer_question(&lab.caller, &answer)
        .unwrap();
    let before = lab.events().len();
    let waiting = lab.history(&context);
    assert!(
        !serde_json::to_string(&waiting)
            .unwrap()
            .contains("independent-private-answer-value")
    );
    assert!(
        !serde_json::to_string(&waiting)
            .unwrap()
            .contains("known-original-private-input")
    );
    assert_eq!(lab.events().len(), before);
    assert_eq!(lab.count("QuestionConsumed"), 0);
    assert_eq!(
        bounded(live.continue_operation(
            &lab.caller,
            &command(json!({"v":1,"action":"continue","operationId":op,"controllerEpoch":1}))
        ))
        .await
        .unwrap()
        .status,
        FlowStatus::Succeeded
    );
    let h = lab.history(&context);
    let raw = serde_json::to_string(&h).unwrap();
    assert!(!raw.contains("independent-private-answer-value"));
    assert!(!raw.contains("Independent source, not a submitted answer."));
    assert!(!raw.contains("record_commitment"));
    assert!(!raw.contains("answer_key"));
    assert_eq!(h.current.as_ref().unwrap().usage.turns, 2);
    let count = lab.events().len();
    assert_eq!(serde_json::to_string(&lab.history(&context)).unwrap(), raw);
    assert_eq!(lab.events().len(), count);
    assert_eq!(lab.count("IntegrationContinueAccepted"), 1);
    lab.unchanged_legacy();
}

#[test]
fn independent_oversized_required_start_is_refused_before_any_admission() {
    let mut lab = Lab::new("code");
    let context = lab.api.new_conversation(&lab.caller).unwrap();
    let mut request = json!({"v":1,"action":"start","workflow":"history","revision":lab.revision,"input":{"content":""},"idempotencyKey":"large"});
    let overhead = serde_json::to_vec(&request).unwrap().len();
    request["input"]["content"] = json!("x".repeat(1024 * 1024 - overhead - 1));
    let request = command(request);
    let before = serde_json::to_string(&lab.events()).unwrap();
    assert!(matches!(
        lab.api
            .start_in_conversation(&lab.caller, &context, &request),
        Err(Error::IntegrationOutputTooLarge)
    ));
    assert_eq!(serde_json::to_string(&lab.events()).unwrap(), before);
    assert_eq!(lab.count("IntegrationOperationBound"), 0);
    assert_eq!(lab.count("IntegrationConversationBound"), 0);
    assert_eq!(lab.count("prompt_dispatch"), 0);
    lab.unchanged_legacy();
}

#[tokio::test]
async fn independent_unmarked_history_refuses_and_separate_unsafe_marker_tamper_fails_closed() {
    // Legitimate unmarked operation: no fabricated full marker or replay.
    let mut lab = Lab::new("code");
    let context = lab.api.new_conversation(&lab.caller).unwrap();
    let req = lab.start_request("old-style", json!({}));
    let mut old = lab.api.start(&lab.caller, &req).unwrap();
    lab.drive(&mut old).await;
    assert!(matches!(
        lab.api.conversation_history(&lab.caller, &context),
        Err(ConversationError::HistoryUnavailable)
    ));
    assert_eq!(lab.count("IntegrationConversationBound"), 0);
    lab.unchanged_legacy();
    // Dedicated unsafe fixture: deliberately corrupt source, never used as pruning evidence.
    let mut unsafe_lab = Lab::new("code");
    let c = unsafe_lab.api.new_conversation(&unsafe_lab.caller).unwrap();
    let mut r = unsafe_lab.start(&c, "tamper-only", json!({}));
    unsafe_lab.drive(&mut r).await;
    let connection = Connection::open(&unsafe_lab.db).unwrap();
    let mutation=connection.execute("UPDATE event_log SET payload=json_set(payload,'$.sanitizer_version',99) WHERE kind='IntegrationConversationBound'",[]);
    if mutation.is_ok() {
        assert!(
            unsafe_lab
                .api
                .conversation_history(&unsafe_lab.caller, &c)
                .is_err()
        );
    } else {
        assert!(
            unsafe_lab
                .api
                .conversation_history(&unsafe_lab.caller, &c)
                .is_ok()
        );
    }
}
