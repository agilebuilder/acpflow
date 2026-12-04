//! ACP v1 adapter for the operator-selected, noninteractive read-only profile.
//! Transport messages select data, never credentials, commands or workspaces.
use super::{
    control::Control,
    facade::{Caller, Integration},
    profile::LaunchProfile,
    request::{Command, Request},
    wire::{Disconnect, EventSink, MAX_BYTES, Wire},
};
use agent_client_protocol::{Agent, Error, schema::ProtocolVersion, v1::schema::*};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    task::JoinHandle,
};

const META: &str = "acpflow/integration";
const TURN_WAIT: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 64;
fn error(code: i32) -> Error {
    Error::new(code, "request_failed")
}
fn unavailable<T>(_: T) -> Error {
    error(-32015)
}
fn start_error(cause: crate::Error) -> Error {
    error(match cause {
        crate::Error::Conflict => -32016,
        crate::Error::Busy => -32010,
        crate::Error::PermissionDenied => -32014,
        crate::Error::InputSchema => -32602,
        _ => -32015,
    })
}

#[derive(Clone)]
struct Completion {
    snapshot: Value,
    error: Option<i32>,
}
#[derive(Default)]
struct Slot {
    fingerprint: Option<String>,
    operation: Option<String>,
    active: bool,
    control: Option<Control>,
    done: Option<watch::Receiver<Option<Completion>>>,
    driver: Option<JoinHandle<()>>,
}
struct Session {
    caller: Caller,
    api: Mutex<Integration>,
    slot: Mutex<Slot>,
    prompt: AtomicBool,
}
struct Adapter {
    profile: Arc<LaunchProfile>,
    ready: AtomicBool,
    sessions: Mutex<BTreeMap<String, Arc<Session>>>,
    sink: EventSink,
    open: Mutex<bool>,
}
impl Adapter {
    fn session(&self, id: &SessionId) -> Result<Arc<Session>, Error> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(error(-32011));
        }
        self.sessions
            .lock()
            .map_err(unavailable)?
            .get(&id.to_string())
            .cloned()
            .ok_or(error(-32014))
    }
    fn cancel(&self, notice: CancelNotification) -> Result<(), Disconnect> {
        let session = self
            .session(&notice.session_id)
            .map_err(|_| Disconnect::CancelRejected)?;
        let slot = session
            .slot
            .lock()
            .map_err(|_| Disconnect::CancelRejected)?;
        // A cancel without owned work is an idempotent no-op, never attach.
        if let (Some(control), Some(op)) = (&slot.control, &slot.operation) {
            let view = session
                .api
                .lock()
                .map_err(|_| Disconnect::CancelRejected)?
                .inspect(&session.caller, op)
                .map_err(|_| Disconnect::CancelRejected)?;
            let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"cancel","operationId":op,"controllerEpoch":view.controller_epoch})).map_err(|_|Disconnect::CancelRejected)?)
                .map_err(|_|Disconnect::CancelRejected)?;
            control
                .cancel(&session.caller, &request)
                .map_err(|_| Disconnect::CancelRejected)?;
        }
        Ok(())
    }
    fn quarantine(&self) -> Vec<Control> {
        // Serialize revocation with every admission, including requests already
        // queued inside the SDK when the transport closes.
        *self.open.lock().unwrap_or_else(|p| p.into_inner()) = false;
        let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let controls: Vec<_> = sessions
            .values()
            .filter_map(|s| {
                s.slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .control
                    .clone()
            })
            .collect();
        for control in &controls {
            let _ = control.quarantine();
        }
        controls
    }
    fn abort_drivers(&self) -> Vec<JoinHandle<()>> {
        let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let drivers: Vec<_> = sessions
            .values()
            .filter_map(|s| {
                s.slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .driver
                    .take()
            })
            .collect();
        for driver in &drivers {
            driver.abort();
        }
        drivers
    }
}
struct Owner(Arc<Adapter>);
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.quarantine();
        self.0.abort_drivers();
    }
}
struct SdkOwner(tokio::task::AbortHandle);
impl Drop for SdkOwner {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct PromptGuard(Arc<Session>);
impl Drop for PromptGuard {
    fn drop(&mut self) {
        self.0.prompt.store(false, Ordering::Release);
    }
}

/// Serve one controller-bearing connection. Every exit revokes owned callbacks
/// before stopping drivers. This does not enable active detach or recovery.
pub async fn serve<R, W>(profile: LaunchProfile, input: R, output: W) -> Disconnect
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (channel, sink, wire) = Wire::new();
    let adapter = Arc::new(Adapter {
        profile: Arc::new(profile),
        ready: AtomicBool::new(false),
        sessions: Mutex::new(BTreeMap::new()),
        sink,
        open: Mutex::new(true),
    });
    let _owner = Owner(adapter.clone());
    let initialize = adapter.clone();
    let new_session = adapter.clone();
    let prompt = adapter.clone();
    let cancel = adapter.clone();
    let sdk = tokio::spawn(async move {
        Agent.v1()
        .on_receive_request(async move |_:InitializeRequest,responder,_cx| {
            let open = initialize.open.lock().map_err(unavailable)?;
            if !*open {return Err(error(-32015));}
            if initialize.ready.swap(true,Ordering::AcqRel) {return Err(error(-32600));}
            let mut response = InitializeResponse::new(ProtocolVersion::V1);
            response.meta = Some(serde_json::from_value(json!({META:{"v":1,"profile":"read_only_v1","catalog":initialize.profile.catalog(),"load":false,"interactions":false,"activeRecovery":false}})).map_err(unavailable)?);
            responder.respond(response)
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async move |request:NewSessionRequest,responder,_cx| {
            let open = new_session.open.lock().map_err(unavailable)?;
            if !*open {return Err(error(-32015));}
            if !new_session.ready.load(Ordering::Acquire) {return Err(error(-32011));}
            if !request.mcp_servers.is_empty() {return Err(error(-32012));}
            let mut sessions = new_session.sessions.lock().map_err(unavailable)?;
            if sessions.len() >= MAX_SESSIONS {return Err(error(-32010));}
            let (api,caller) = new_session.profile.connect().map_err(|_|error(-32014))?;
            let id = format!("acp_{}",uuid::Uuid::new_v4().simple());
            sessions.insert(id.clone(),Arc::new(Session { caller,api:Mutex::new(api),slot:Mutex::new(Slot::default()),prompt:AtomicBool::new(false) }));
            // request.cwd deliberately grants no filesystem authority.
            responder.respond(NewSessionResponse::new(id))
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async move |request:PromptRequest,responder,cx| {
            // Keep the SDK incoming actor available for other requests. The
            // bounded wire ledger still caps all waiting responders at32.
            let prompt = prompt.clone();
            cx.spawn(async move {
                responder.respond_with_result(turn(prompt,request).await)
            })?;
            Ok(())
        },agent_client_protocol::on_receive_request!())
        .connect_to(channel).await
    });
    let _sdk_owner = SdkOwner(sdk.abort_handle());
    let reason = wire
        .run(input, output, move |notice| cancel.cancel(notice))
        .await;
    let controls = adapter.quarantine();
    // Best effort stop only; retained quiescing state is not native proof.
    let _ = tokio::time::timeout(Duration::from_secs(30), async {
        for control in &controls {
            let _ = control.stop_runtime_after_quarantine().await;
        }
    })
    .await;
    for driver in adapter.abort_drivers() {
        let _ = driver.await;
    }
    sdk.abort();
    let _ = sdk.await;
    reason
}

async fn turn(adapter: Arc<Adapter>, request: PromptRequest) -> Result<PromptResponse, Error> {
    let session = adapter.session(&request.session_id)?;
    if session.prompt.swap(true, Ordering::AcqRel) {
        return Err(error(-32010));
    }
    let _prompt_guard = PromptGuard(session.clone());
    let [ContentBlock::Text(text)] = request.prompt.as_slice() else {
        return Err(error(-32012));
    };
    let invocation = Request::parse(text.text.as_bytes()).map_err(|_| error(-32602))?;
    let Command::Start {
        workflow, revision, ..
    } = invocation.command()
    else {
        return Err(error(-32012));
    };
    if !adapter
        .profile
        .catalog()
        .iter()
        .any(|e| &e.workflow == workflow && &e.revision == revision)
    {
        return Err(error(-32014));
    }
    let fingerprint = crate::event::digest(
        crate::event::canonical_encode(&invocation)
            .map_err(unavailable)?
            .as_bytes(),
    );
    let (operation, mut done) = {
        let open = adapter.open.lock().map_err(unavailable)?;
        if !*open {
            return Err(error(-32015));
        }
        let mut slot = session.slot.lock().map_err(unavailable)?;
        let mut api = session.api.lock().map_err(unavailable)?;
        if api
            .catalog_profile(&session.caller, workflow, revision)
            .map_err(start_error)?
            != "read_only_v1"
        {
            return Err(error(-32012));
        }
        if slot.active && slot.fingerprint.as_deref() != Some(&fingerprint) {
            return Err(error(-32010));
        }
        let mut receipt = api
            .start(&session.caller, &invocation)
            .map_err(start_error)?;
        let operation = receipt.view.operation_id.clone();
        if let Some(mut controller) = receipt.controller.take() {
            let control = controller.control();
            let (sender, receiver) = watch::channel(None);
            slot.active = true;
            slot.operation = Some(operation.clone());
            slot.fingerprint = Some(fingerprint);
            slot.control = Some(control.clone());
            slot.done = Some(receiver.clone());
            let driver_session = session.clone();
            let driver_adapter = adapter.clone();
            let sid = request.session_id.clone();
            let op = operation.clone();
            let observer_sink = adapter.sink.clone();
            let store_id = session.caller.installation.clone();
            let observer = Arc::new(move |event: &crate::event::Event| {
                match project(&sid, &store_id, event) {
                    Ok(Some(notification)) => {
                        let _ = observer_sink.send(notification);
                    }
                    Err(()) => observer_sink.disconnect(),
                    Ok(None) => {}
                }
                // Transport loss must not become an Engine business failure.
                Ok(())
            });
            let sid = request.session_id.clone();
            slot.driver = Some(tokio::spawn(async move {
                let outcome = controller
                    .drive(observer, driver_adapter.profile.worker())
                    .await;
                if !outcome
                    .as_ref()
                    .is_ok_and(|outcome| outcome.status.terminal())
                {
                    let _ = control.quarantine();
                }
                let result = snapshot(&driver_session, &op);
                let completion = match result {
                    Ok(value) => {
                        let mut completion = Completion {
                            snapshot: value,
                            error: outcome.err().map(|_| -32015),
                        };
                        if publish(&driver_adapter.sink, &sid, &mut completion)
                            .await
                            .is_err()
                        {
                            completion.error = Some(-32015);
                        }
                        if completion.snapshot["operation"]["controllerPhase"] == "detached"
                            && let Ok(mut slot) = driver_session.slot.lock()
                        {
                            slot.active = false;
                        }
                        completion
                    }
                    Err(_) => Completion {
                        snapshot: Value::Null,
                        error: Some(-32015),
                    },
                };
                let _ = sender.send(Some(completion));
            }));
            (operation, Some(receiver))
        } else {
            let receiver = if slot.operation.as_deref() == Some(&operation) {
                slot.done.clone()
            } else {
                None
            };
            (operation, receiver)
        }
    };
    if let Some(receiver) = done.as_mut() {
        let completion = tokio::time::timeout(TURN_WAIT, async {
            loop {
                if let Some(value) = receiver.borrow().clone() {
                    return Ok::<Completion, Error>(value);
                }
                receiver.changed().await.map_err(unavailable)?;
            }
        })
        .await;
        if let Ok(result) = completion {
            return response(result?);
        }
    }
    // Idempotent read or an alive-stdio wait deadline: no new execution/cancel.
    let mut completion = Completion {
        snapshot: snapshot(&session, &operation)?,
        error: None,
    };
    publish(&adapter.sink, &request.session_id, &mut completion).await?;
    response(completion)
}

fn snapshot(session: &Session, operation: &str) -> Result<Value, Error> {
    serde_json::to_value(
        session
            .api
            .lock()
            .map_err(unavailable)?
            .snapshot(&session.caller, operation)
            .map_err(unavailable)?,
    )
    .map_err(unavailable)
}
fn message(sid: &SessionId, value: &Value) -> Result<SessionNotification, Error> {
    Ok(SessionNotification::new(
        sid.clone(),
        SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(
            serde_json::to_string(value).map_err(unavailable)?,
        )))),
    ))
}
async fn publish(
    sink: &EventSink,
    sid: &SessionId,
    completion: &mut Completion,
) -> Result<(), Error> {
    let mut notification = message(sid, &completion.snapshot)?;
    let length = serde_json::to_vec(
        &json!({"jsonrpc":"2.0","method":"session/update","params":notification}),
    )
    .map_err(unavailable)?
    .len()
        + 1;
    if length > MAX_BYTES {
        completion.snapshot["output"] = Value::Null;
        completion.snapshot["error"] = json!({"code":"output_too_large"});
        completion.error = Some(-32013);
        notification = message(sid, &completion.snapshot)?;
    }
    sink.send(notification)
        .map_err(unavailable)?
        .await
        .map_err(unavailable)
}
fn response(completion: Completion) -> Result<PromptResponse, Error> {
    if let Some(code) = completion.error {
        return Err(error(code));
    }
    let reason = if completion.snapshot["operation"]["status"] == "cancelled" {
        StopReason::Cancelled
    } else {
        StopReason::EndTurn
    };
    let mut response = PromptResponse::new(reason);
    response.meta = Some(serde_json::from_value(json!({META:{"v":1,"operation":completion.snapshot["operation"],"pending": completion.snapshot["operation"]["controllerPhase"] != "detached"}})).map_err(unavailable)?);
    Ok(response)
}

fn project(
    sid: &SessionId,
    store_id: &str,
    event: &crate::event::Event,
) -> Result<Option<SessionNotification>, ()> {
    let status = match event.kind.as_str() {
        "NodeStart" => "in_progress",
        "NodeComplete" => "completed",
        "NodeFailed" | "NodeCancelled" => "failed",
        _ => return Ok(None),
    };
    let node = event.node_instance_id.as_deref().ok_or(())?;
    let attempt = event
        .event_id
        .rsplit(':')
        .nth(1)
        .ok_or(())?
        .parse::<u32>()
        .map_err(|_| ())?;
    let id = format!("{node}:{attempt}");
    let update = if event.kind == "NodeStart" {
        json!({"sessionUpdate":"tool_call","toolCallId":id,"title":"Workflow node","kind":"other","status":status})
    } else {
        json!({"sessionUpdate":"tool_call_update","toolCallId":id,"status":status})
    };
    let mut value = json!({"sessionId":sid,"update":update});
    value["update"]["_meta"] = json!({META:{"v":1,"storeId":store_id,"flowId":event.flow_instance_id,"eventId":event.event_id,"seq":event.seq.to_string(),"nodeId":node,"attempt":attempt}});
    serde_json::from_value(value).map(Some).map_err(|_| ())
}
