//! Independent public Pool/Session fault fixtures; no real Runtime/model.
use acpflow::{
    Error,
    acp::{EventSink, Pool, Session},
    definition::{Permission, Runtime},
    envelope::StopReason,
};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const CANARY: &str = "INDEPENDENT_PRIVATE_CONNECTION_CANARY_雪";
const PEER: &str = r#"
import json,os,sys
sys.stdin.reconfigure(encoding='utf-8')
sys.stdout.reconfigure(encoding='utf-8',newline='\n')
mode=sys.argv[1]
canary='INDEPENDENT_PRIVATE_CONNECTION_CANARY_雪'
session=canary+'_wire_session'
pending=None
def send(x):
 print(json.dumps(x,ensure_ascii=False,separators=(',',':')),flush=True)
def result(i,value):send({'jsonrpc':'2.0','id':i,'result':value})
def failure(i,code):
 send({'jsonrpc':'2.0','id':i,'error':{'code':code,'message':canary*256,'data':{'private':canary,'reason':'incoming_transport_closed'}}})
def chunk():
 send({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':session,'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':'independent fixture text'}}}})
sys.stderr.write(canary+'\n');sys.stderr.flush()
for line in sys.stdin:
 message=json.loads(line);method=message.get('method');i=message.get('id')
 if method=='initialize':
  if mode=='initialize_error':failure(i,-32603)
  else:result(i,{'protocolVersion':1,'agentCapabilities':{'loadSession':True}})
 elif method=='session/new':
  if mode=='new_error':failure(i,-32602)
  else:result(i,{'sessionId':session})
 elif method in ('session/resume','session/load'):
  failure(i,-32002 if mode=='resume_missing' else -32603)
 elif method=='session/prompt':
  chunk()
  if mode=='prompt_known':failure(i,-32603)
  elif mode=='prompt_other':failure(i,17933491)
  elif mode=='prompt_eof':sys.stdout.flush();os.close(sys.stdout.fileno())
  elif mode=='prompt_invalid_typed':result(i,{'stopReason':12345,'private':canary})
  elif mode=='wait_cancel':pending=i
  else:result(i,{'stopReason':'end_turn'})
 elif method=='session/cancel':
  if pending is not None:result(pending,{'stopReason':'cancelled'});pending=None
 elif i is not None:failure(i,-32601)
"#;

type Events = Arc<Mutex<Vec<(String, Value)>>>;
fn log() -> (EventSink, Events) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let copy = events.clone();
    (
        Arc::new(move |kind, value| {
            copy.lock().unwrap().push((kind.into(), value));
            Ok(())
        }),
        events,
    )
}
struct Fixture {
    _root: tempfile::TempDir,
    pool: Pool,
    runtime: Runtime,
    workspace: std::path::PathBuf,
    spawn_sink: EventSink,
    spawn_events: Events,
}
fn actual_python_interpreter() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        // Bind the actual interpreter rather than a Windows application alias
        // that may supervise the child and keep its own pipe endpoints open.
        let mut command =
            std::process::Command::new(if cfg!(windows) { "python" } else { "python3" });
        command.args(["-I", "-B", "-c", "import sys; print(sys.executable)"]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let output = match command.output() {
            Ok(output) => output,
            Err(_) => panic!("independent interpreter discovery unavailable"),
        };
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "independent interpreter discovery failed"
        );
        let text = match String::from_utf8(output.stdout) {
            Ok(text) => text,
            Err(_) => panic!("independent interpreter path is not UTF-8"),
        };
        assert_eq!(text.lines().count(), 1, "one interpreter path required");
        let path = std::path::Path::new(text.trim());
        assert!(
            path.is_absolute() && path.is_file(),
            "absolute interpreter file required"
        );
        path.to_string_lossy().into_owned()
    })
    .as_str()
}
impl Fixture {
    fn new(mode: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let peer = root.path().join("independent_connection_peer.py");
        std::fs::write(&peer, PEER).unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let (spawn_sink, spawn_events) = log();
        Self {
            _root: root,
            pool: Pool::new(2),
            runtime: Runtime {
                command: actual_python_interpreter().into(),
                args: vec![
                    "-u".into(),
                    peer.to_string_lossy().into_owned(),
                    mode.into(),
                ],
                idle_ttl: "5m".into(),
                secret_env_allowlist: vec![],
            },
            workspace,
            spawn_sink,
            spawn_events,
        }
    }
    async fn connect(&self) -> acpflow::Result<Arc<Session>> {
        self.pool
            .get_or_spawn(
                ("independent", "connection"),
                &self.runtime,
                &self.workspace,
                &[],
                &Permission::Inherit,
                self.spawn_sink.clone(),
            )
            .await
    }
}
fn diagnostics(events: &Events) -> Vec<Value> {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|(kind, _)| kind == "agent_connection_diagnostic")
        .map(|(_, value)| value.clone())
        .collect()
}
fn owner(events: &Events) -> Value {
    let rows: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|(kind, _)| kind == "process_exit")
        .map(|(_, value)| value.clone())
        .collect();
    assert_eq!(rows.len(), 1, "one original post-cleanup process_exit");
    rows[0]["connection_diagnostic"].clone()
}
fn safe_descriptor(value: &Value) {
    let object = value.as_object().expect("typed diagnostic object");
    let expected: BTreeSet<_> = [
        "schema_version",
        "connection_id",
        "phase",
        "category",
        "rpc_code",
        "rpc_code_state",
        "termination_trigger",
        "owned_wait_result",
        "native_exit_code",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        object.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        expected
    );
    assert_eq!(value["schema_version"], 1);
    uuid::Uuid::parse_str(value["connection_id"].as_str().unwrap()).unwrap();
    assert!(
        value["native_exit_code"].is_null(),
        "Result<()> is never an exit code"
    );
    let encoded = serde_json::to_vec(value).unwrap();
    assert!(encoded.len() <= 1024);
    let text = String::from_utf8(encoded).unwrap();
    assert!(!text.contains(CANARY));
    assert!(!text.contains(&acpflow::event::digest(CANARY.as_bytes())));
    assert!(!text.contains("wire_session") && !text.contains("independent_connection_peer.py"));
}
fn foreground_error(events: &Events, phase: &str, code: Option<i64>, state: &str) -> Value {
    let values = diagnostics(events);
    assert_eq!(values.len(), 1);
    let value = values[0].clone();
    safe_descriptor(&value);
    assert_eq!(value["phase"], phase);
    assert_eq!(
        value["category"], "rpc_or_sdk_error",
        "peer data.reason must not forge SDK transport origin"
    );
    assert_eq!(value["rpc_code"].as_i64(), code);
    assert_eq!(value["rpc_code_state"], state);
    assert!(value["termination_trigger"].is_null() && value["owned_wait_result"].is_null());
    value
}
fn assert_pair(foreground: &Value, owner: &Value) {
    safe_descriptor(owner);
    assert_eq!(foreground["connection_id"], owner["connection_id"]);
    assert!(
        [
            "connection_completed",
            "owned_wait_completed",
            "stop_signalled"
        ]
        .contains(&owner["termination_trigger"].as_str().unwrap())
    );
}

#[tokio::test]
async fn independent_prompt_rpc_after_chunk_is_private_and_pairs_original_spawn_owner() {
    for (mode, code, state) in [
        ("prompt_known", Some(-32603), "known"),
        ("prompt_other", None, "other"),
    ] {
        let fixture = Fixture::new(mode);
        let session = fixture.connect().await.unwrap();
        let (turn_sink, turn_events) = log();
        session
            .open(None, turn_sink.clone(), Arc::new(|_| Ok(())))
            .await
            .unwrap();
        let result = session
            .prompt(
                "private input",
                turn_sink,
                CancellationToken::new(),
                Duration::from_secs(5),
            )
            .await;
        session.close().await;
        fixture.pool.shutdown().await;
        assert!(matches!(result, Err(Error::Agent)));
        assert!(
            turn_events
                .lock()
                .unwrap()
                .iter()
                .any(|(kind, _)| kind == "session_update")
        );
        let foreground = foreground_error(&turn_events, "prompt", code, state);
        assert_pair(&foreground, &owner(&fixture.spawn_events));
        assert!(
            !turn_events
                .lock()
                .unwrap()
                .iter()
                .any(|(kind, _)| kind == "process_exit")
        );
    }
}

#[tokio::test]
async fn independent_new_session_rejection_keeps_agent_mapping_and_phase() {
    let fixture = Fixture::new("new_error");
    let session = fixture.connect().await.unwrap();
    let (sink, events) = log();
    let result = session.open(None, sink, Arc::new(|_| Ok(()))).await;
    session.close().await;
    fixture.pool.shutdown().await;
    assert!(matches!(result, Err(Error::Agent)));
    assert_pair(
        &foreground_error(&events, "new_session", Some(-32602), "known"),
        &owner(&fixture.spawn_events),
    );
}

#[tokio::test]
async fn independent_resume_missing_preserves_fallback_without_killing_usable_session() {
    let fixture = Fixture::new("resume_missing");
    let session = fixture.connect().await.unwrap();
    let (sink, events) = log();
    let result = session
        .open(
            Some("private-resume-id"),
            sink.clone(),
            Arc::new(|_| Ok(())),
        )
        .await;
    let healthy = session.healthy();
    let fallback = session.open(None, sink, Arc::new(|_| Ok(()))).await;
    session.close().await;
    fixture.pool.shutdown().await;
    assert!(matches!(result, Err(Error::SessionUnavailable)));
    assert!(healthy && fallback.is_ok());
    assert_pair(
        &foreground_error(&events, "resume_session", Some(-32002), "known"),
        &owner(&fixture.spawn_events),
    );
}

#[tokio::test]
async fn independent_other_resume_error_does_not_gain_unavailable_fallback() {
    let fixture = Fixture::new("resume_other");
    let session = fixture.connect().await.unwrap();
    let (sink, events) = log();
    let result = session
        .open(Some("private-resume-id"), sink, Arc::new(|_| Ok(())))
        .await;
    session.close().await;
    fixture.pool.shutdown().await;
    assert!(matches!(result, Err(Error::Agent)));
    assert_pair(
        &foreground_error(&events, "resume_session", Some(-32603), "known"),
        &owner(&fixture.spawn_events),
    );
}

#[tokio::test]
async fn independent_initialize_rpc_error_is_owner_fact_not_duplicate_foreground_rpc() {
    let fixture = Fixture::new("initialize_error");
    let result = fixture.connect().await;
    fixture.pool.shutdown().await;
    assert!(matches!(result, Err(Error::Agent)));
    let exit = owner(&fixture.spawn_events);
    safe_descriptor(&exit);
    assert_eq!(exit["phase"], "initialize_ready");
    assert_eq!(exit["category"], "rpc_or_sdk_error");
    assert_eq!(exit["rpc_code"], -32603);
    assert_eq!(exit["termination_trigger"], "connection_completed");
    let foreground = diagnostics(&fixture.spawn_events);
    assert_eq!(foreground.len(), 1);
    safe_descriptor(&foreground[0]);
    assert_eq!(foreground[0]["category"], "local_ready_closed");
    assert!(foreground[0]["rpc_code"].is_null());
    assert_pair(&foreground[0], &exit);
}

#[tokio::test]
async fn independent_normal_response_and_reuse_do_not_fabricate_failure_or_new_connection() {
    let fixture = Fixture::new("normal");
    let session = fixture.connect().await.unwrap();
    let reused = fixture.connect().await.unwrap();
    assert!(Arc::ptr_eq(&session, &reused));
    let (sink, events) = log();
    session
        .open(None, sink.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let result = session
        .prompt(
            "normal",
            sink,
            CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await;
    session.close().await;
    fixture.pool.shutdown().await;
    let turn = result.unwrap();
    assert_eq!(turn.text, "independent fixture text");
    assert_eq!(turn.stop_reason, StopReason::EndTurn);
    assert!(diagnostics(&events).is_empty());
    let exit = owner(&fixture.spawn_events);
    safe_descriptor(&exit);
    assert!(exit["rpc_code"].is_null());
}

#[tokio::test]
async fn independent_cancel_after_real_chunk_stays_local_and_never_rpc_diagnostic() {
    let fixture = Fixture::new("wait_cancel");
    let session = fixture.connect().await.unwrap();
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let (ordinary, events) = log();
    let sink: EventSink = Arc::new(move |kind, value| {
        if kind == "session_update" {
            token.cancel();
        }
        ordinary(kind, value)
    });
    session
        .open(None, sink.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let result = session
        .prompt(
            "cancel on actual fixture chunk",
            sink,
            cancel,
            Duration::from_secs(5),
        )
        .await;
    session.close().await;
    fixture.pool.shutdown().await;
    assert!(matches!(result, Err(Error::AgentCancelled)));
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|(kind, _)| kind == "session_update")
    );
    assert!(diagnostics(&events).is_empty());
    safe_descriptor(&owner(&fixture.spawn_events));
}

const STORE_CONNECTION: &str = "8f78b09e-e2b7-4a28-b8e1-77592b911e14";
fn store_diagnostic() -> Value {
    serde_json::json!({
        "schema_version":1,"connection_id":STORE_CONNECTION,"phase":"prompt",
        "category":"rpc_or_sdk_error","rpc_code":-32603,"rpc_code_state":"known",
        "termination_trigger":null,"owned_wait_result":null,"native_exit_code":null
    })
}
fn synthetic_store() -> (tempfile::TempDir, acpflow::store::Store) {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("flow.json");
    let definition = serde_json::json!({
        "acpflow_version":"1","flow":{"id":"independent-diagnostic-store","contract_version":"1"},
        "runtimes":{},"nodes":[{"id":"one","type":"code","input":{"source":"flow.input"},"code":"return true;"}],
        "edges":[{"id":"begin","from":"start","to":"one"},{"id":"end","from":"one","to":"end"}]
    });
    std::fs::write(&source, serde_json::to_vec(&definition).unwrap()).unwrap();
    let loaded = acpflow::definition::LoadedDefinition::load(&source).unwrap();
    let mut store = acpflow::store::Store::open(&root.path().join("synthetic.db")).unwrap();
    store
        .create_flow(
            "independent-diagnostic-flow",
            &loaded,
            &serde_json::json!({"password":CANARY,"access_token":STORE_CONNECTION}),
            root.path(),
        )
        .unwrap();
    (root, store)
}
fn record_payload(
    store: &mut acpflow::store::Store,
    id: &str,
    kind: &str,
    payload: Value,
) -> Value {
    store
        .record(acpflow::event::NewEvent {
            event_id: id.into(),
            flow_instance_id: "independent-diagnostic-flow".into(),
            node_instance_id: None,
            kind: kind.into(),
            payload,
        })
        .unwrap();
    store
        .events(Some("independent-diagnostic-flow"))
        .unwrap()
        .into_iter()
        .find(|event| event.event_id == id)
        .unwrap()
        .payload
}

#[test]
fn independent_store_new_kind_correlation_does_not_restore_arbitrary_secret_siblings() {
    let (_root, mut store) = synthetic_store();
    for (index, (attempt, turn)) in [
        (
            serde_json::json!(CANARY),
            serde_json::json!({"body":CANARY}),
        ),
        (
            serde_json::json!({"body":CANARY}),
            serde_json::json!(CANARY),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut payload = store_diagnostic();
        payload["attempt"] = attempt;
        payload["turn_id"] = turn;
        let saved = record_payload(
            &mut store,
            &format!("independent-correlation-{index}"),
            "agent_connection_diagnostic",
            payload,
        );
        assert_eq!(
            saved["connection_id"], STORE_CONNECTION,
            "valid DTO is restored"
        );
        assert!(
            !serde_json::to_string(&saved).unwrap().contains(CANARY),
            "correlation siblings must use ordinary redaction"
        );
    }
    let mut valid = store_diagnostic();
    valid["attempt"] = serde_json::json!(3);
    valid["turn_id"] = serde_json::json!("91703457-1d70-4f79-b894-f847608cc88b");
    let saved = record_payload(
        &mut store,
        "independent-valid-correlation",
        "agent_connection_diagnostic",
        valid,
    );
    assert_eq!(saved["attempt"], 3);
    assert_eq!(saved["turn_id"], "91703457-1d70-4f79-b894-f847608cc88b");
}

#[test]
fn independent_store_exemption_is_only_exact_top_level_or_process_exit_dto() {
    let (_root, mut store) = synthetic_store();
    let nested = serde_json::json!({"pid":7,"connection_diagnostic":store_diagnostic(),"private_payload":CANARY});
    let exit = record_payload(
        &mut store,
        "independent-exit",
        "process_exit",
        nested.clone(),
    );
    assert_eq!(
        exit["connection_diagnostic"]["connection_id"],
        STORE_CONNECTION
    );
    assert!(!serde_json::to_string(&exit).unwrap().contains(CANARY));
    let update = record_payload(
        &mut store,
        "independent-agent-update",
        "session_update",
        nested,
    );
    assert_ne!(
        update["connection_diagnostic"]["connection_id"], STORE_CONNECTION,
        "same-named Agent data is not machine control"
    );
    assert!(!serde_json::to_string(&update).unwrap().contains(CANARY));
    let mut extra = store_diagnostic();
    extra["private_payload"] = serde_json::json!(CANARY);
    let invalid = record_payload(
        &mut store,
        "independent-extra-field",
        "agent_connection_diagnostic",
        extra,
    );
    assert_ne!(
        invalid["connection_id"], STORE_CONNECTION,
        "extra field invalidates the whole machine DTO exemption"
    );
    assert!(!serde_json::to_string(&invalid).unwrap().contains(CANARY));
}

#[tokio::test]
async fn independent_real_transport_eof_has_trusted_origin_without_inventing_native_exit() {
    let fixture = Fixture::new("prompt_eof");
    let session = fixture.connect().await.unwrap();
    let (sink, events) = log();
    session
        .open(None, sink.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let result = session
        .prompt(
            "EOF fixture",
            sink,
            CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await;
    session.close().await;
    fixture.pool.shutdown().await;
    // Fixed type labels only: never Debug/Display the error, response or text.
    eprintln!(
        "independent_eof_result={}",
        match &result {
            Ok(_) => "ok",
            Err(Error::Agent) => "agent",
            Err(Error::AgentTimeout) => "agent_timeout",
            Err(Error::AgentCancelled) => "agent_cancelled",
            Err(Error::Storage) => "storage",
            Err(_) => "other_typed_error",
        }
    );
    assert!(matches!(result, Err(Error::Agent)));
    let values = diagnostics(&events);
    assert_eq!(values.len(), 1);
    safe_descriptor(&values[0]);
    assert_eq!(values[0]["phase"], "prompt");
    assert_eq!(values[0]["category"], "incoming_transport_closed");
    assert_eq!(values[0]["rpc_code"], -32603);
    assert_eq!(values[0]["rpc_code_state"], "known");
    assert_pair(&values[0], &owner(&fixture.spawn_events));
}

#[tokio::test]
async fn independent_invalid_typed_prompt_response_is_not_a_forged_transport_failure() {
    let fixture = Fixture::new("prompt_invalid_typed");
    let session = fixture.connect().await.unwrap();
    let (sink, events) = log();
    session
        .open(None, sink.clone(), Arc::new(|_| Ok(())))
        .await
        .unwrap();
    let result = session
        .prompt(
            "invalid typed fixture",
            sink,
            CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await;
    session.close().await;
    fixture.pool.shutdown().await;
    assert!(matches!(result, Err(Error::Agent)));
    // Pinned SDK JsonRpcResponse::from_json -> util::json_cast reports
    // deserialization as its unmarked -32700 parse error, not transport EOF.
    let value = foreground_error(&events, "prompt", Some(-32700), "known");
    assert_pair(&value, &owner(&fixture.spawn_events));
}

#[tokio::test]
async fn independent_tokio_owned_pipe_observes_eof_while_same_peer_is_alive() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let fixture = Fixture::new("prompt_eof");
    let mut command = tokio::process::Command::new(&fixture.runtime.command);
    command
        .args(&fixture.runtime.args)
        .current_dir(&fixture.workspace)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    // Exercise the same Tokio -> futures read compatibility boundary used by
    // ByteStreams, then adapt back for this test's existing Tokio read API.
    let output = tokio_util::compat::TokioAsyncReadCompatExt::compat(output);
    let output = tokio_util::compat::FuturesAsyncReadCompatExt::compat(output);
    let mut output = BufReader::new(output);
    let mut stderr = child.stderr.take().unwrap();
    let drain = tokio::spawn(async move {
        let mut bytes = [0u8; 1024];
        while matches!(stderr.read(&mut bytes).await, Ok(n) if n > 0) {}
    });
    let observed: Result<(), &'static str> = async {
        for (index, method) in ["initialize", "session/new", "session/prompt"]
            .into_iter()
            .enumerate()
        {
            let request =
                serde_json::json!({"jsonrpc":"2.0","id":index+1,"method":method,"params":{}});
            let bytes = serde_json::to_vec(&request).map_err(|_| "request_encode")?;
            input.write_all(&bytes).await.map_err(|_| "request_write")?;
            input
                .write_all(b"\n")
                .await
                .map_err(|_| "request_newline")?;
            input.flush().await.map_err(|_| "request_flush")?;
            let mut line = String::new();
            let count = tokio::time::timeout(Duration::from_secs(2), output.read_line(&mut line))
                .await
                .map_err(|_| "fixture_reply_timeout")?
                .map_err(|_| "fixture_reply_io")?;
            if count == 0 {
                return Err("premature_eof");
            }
            let reply: Value = serde_json::from_str(&line).map_err(|_| "fixture_reply_json")?;
            if index < 2 {
                if reply["id"] != serde_json::json!(index + 1) {
                    return Err("fixture_reply_id");
                }
            } else if reply["method"] != "session/update" {
                return Err("fixture_chunk_missing");
            }
        }
        let mut byte = [0u8; 1];
        let count = tokio::time::timeout(Duration::from_secs(2), output.read(&mut byte))
            .await
            .map_err(|_| "tokio_eof_timeout")?
            .map_err(|_| "tokio_eof_io")?;
        if count != 0 {
            return Err("unexpected_stdout_after_chunk");
        }
        if child.try_wait().map_err(|_| "owned_status_io")?.is_some() {
            return Err("peer_exited_instead_of_pipe_eof");
        }
        Ok(())
    }
    .await;
    // Always close this directly held fixture and observe its exit before the
    // assertion. No numeric-PID signal, model, Engine connection or OS sampler.
    drop(input);
    let exit = match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
        Ok(status) => status.unwrap(),
        Err(_) => {
            child.kill().await.unwrap();
            child.wait().await.unwrap()
        }
    };
    drain.abort();
    let _ = drain.await;
    eprintln!(
        "independent_tokio_eof_result={}",
        observed.err().unwrap_or("eof_with_peer_alive")
    );
    assert!(
        observed.is_ok(),
        "fixed EOF classification above retains the original pure-pipe oracle"
    );
    assert!(
        exit.success(),
        "ordinary stdin closure retires the owned fixture"
    );
}
