use super::session::{Capture, EventSink, Session};
use crate::{
    Error, Result,
    definition::{Permission, Runtime},
    workspace::Workspace,
};
use agent_client_protocol::{
    Agent, ByteStreams, Client,
    schema::ProtocolVersion,
    v1::{ConnectionTo, schema::*},
};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::{Mutex as AsyncMutex, oneshot},
};
use tokio_util::{
    compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt},
    sync::CancellationToken,
};

fn protocol_error() -> agent_client_protocol::Error {
    agent_client_protocol::Error::invalid_params()
}
struct SpawnCancellation {
    stop: CancellationToken,
    armed: bool,
}

// The original single Ready deadline, factored for deterministic clock tests.
pub(super) async fn wait_ready<T>(
    receiver: oneshot::Receiver<T>,
) -> std::result::Result<T, super::diagnostic::Category> {
    match tokio::time::timeout(Duration::from_secs(30), receiver).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(super::diagnostic::Category::LocalReadyClosed),
        Err(_) => Err(super::diagnostic::Category::LocalReadyTimeout),
    }
}

// Same post-cleanup machine write; a failed native finish must never call it.
pub(super) fn emit_exit(
    native_cleanup: bool,
    pid: u32,
    diagnostic: &super::diagnostic::Diagnostic,
    sink: &EventSink,
) {
    if native_cleanup {
        let mut payload = json!({"pid":pid});
        if let Ok(diagnostic) = diagnostic.payload() {
            payload["connection_diagnostic"] = diagnostic;
        }
        let _ = sink("process_exit", payload);
    }
}
impl Drop for SpawnCancellation {
    fn drop(&mut self) {
        if self.armed {
            self.stop.cancel();
        }
    }
}

pub(crate) async fn spawn(
    runtime: &Runtime,
    workspace: &Path,
    deny: &[String],
    permission: &Permission,
    sink: EventSink,
    slots: Arc<tokio::sync::Semaphore>,
) -> Result<Session> {
    spawn_inner(
        runtime,
        workspace,
        deny,
        permission,
        sink,
        slots,
        Mode {
            context: None,
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            plain: None,
            #[cfg(feature = "integration")]
            questions: false,
        },
    )
    .await
}
pub(crate) async fn spawn_injected(
    context: Arc<super::injected::Context>,
    sink: EventSink,
    slots: Arc<tokio::sync::Semaphore>,
) -> Result<Session> {
    spawn_inner(
        &context.runtime,
        &context.workspace,
        &context.deny,
        &context.permission,
        sink,
        slots,
        Mode {
            context: Some(context.clone()),
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            plain: None,
            #[cfg(feature = "integration")]
            questions: false,
        },
    )
    .await
}
struct Mode {
    context: Option<Arc<super::injected::Context>>,
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    plain: Option<Arc<super::plain_custody::Context>>,
    #[cfg(feature = "integration")]
    questions: bool,
}
#[cfg(feature = "integration")]
pub(crate) async fn spawn_questions(
    runtime: &Runtime,
    workspace: &Path,
    deny: &[String],
    permission: &Permission,
    sink: EventSink,
    slots: Arc<tokio::sync::Semaphore>,
    context: Option<Arc<super::injected::Context>>,
) -> Result<Session> {
    spawn_inner(
        runtime,
        workspace,
        deny,
        permission,
        sink,
        slots,
        Mode {
            context,
            #[cfg(any(windows, target_os = "linux"))]
            plain: None,
            questions: true,
        },
    )
    .await
}
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
pub(crate) async fn spawn_plain_custody(
    context: Arc<super::plain_custody::Context>,
    sink: EventSink,
    slots: Arc<tokio::sync::Semaphore>,
) -> Result<Session> {
    spawn_inner(
        &context.runtime,
        &context.workspace,
        &context.deny,
        &context.permission,
        sink,
        slots,
        Mode {
            context: None,
            plain: Some(context.clone()),
            questions: context.questions,
        },
    )
    .await
}
enum Process {
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    PlainCustody(Arc<super::plain_custody::Context>),
    Plain(Box<tokio::process::Child>),
    #[cfg(any(windows, target_os = "linux"))]
    Native(Box<super::injected::Native>),
    #[cfg(target_os = "macos")]
    Mac(Box<super::macos_injected::Native>),
}
struct Transport {
    stdin: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    stdout: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
    stderr: Option<tokio::process::ChildStderr>,
}
impl Process {
    fn child(&mut self) -> Result<&mut tokio::process::Child> {
        match self {
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            Self::PlainCustody(_) => Err(Error::Configuration),
            Self::Plain(child) => Ok(child),
            #[cfg(any(windows, target_os = "linux"))]
            Self::Native(native) => native.child(),
            #[cfg(target_os = "macos")]
            Self::Mac(_) => Err(Error::Configuration),
        }
    }
    fn pid(&mut self) -> Result<u32> {
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if let Self::PlainCustody(context) = self {
            return context.pid();
        }
        #[cfg(target_os = "macos")]
        if let Self::Mac(native) = self {
            return Ok(native.pid());
        }
        self.child()?.id().ok_or(Error::Agent)
    }
    fn streams(&mut self) -> Result<Transport> {
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if let Self::PlainCustody(context) = self {
            let (stdin, stdout) = context.take_streams()?;
            return Ok(Transport {
                stdin: Box::new(stdin),
                stdout: Box::new(stdout),
                stderr: None,
            });
        }
        #[cfg(target_os = "macos")]
        if let Self::Mac(native) = self {
            let (stdout, stdin) = native.take_stream()?.into_split();
            return Ok(Transport {
                stdin: Box::new(super::macos_injected::DeferredWrite::new(stdin)),
                stdout: Box::new(stdout),
                stderr: None,
            });
        }
        let child = self.child()?;
        Ok(Transport {
            stdin: Box::new(child.stdin.take().ok_or(Error::Agent)?),
            stdout: Box::new(child.stdout.take().ok_or(Error::Agent)?),
            stderr: child.stderr.take(),
        })
    }
    async fn wait(&mut self) -> Result<()> {
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if let Self::PlainCustody(context) = self {
            // Observe the actual helper child, never our own worker join/token.
            return context.wait_helper().await;
        }
        #[cfg(target_os = "macos")]
        if let Self::Mac(native) = self {
            return native.wait().await;
        }
        self.child()?.wait().await.map_err(|_| Error::Agent)?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    fn privacy(&self) -> Result<Option<Arc<super::macos_send::PrivacyGuard>>> {
        match self {
            Self::Mac(native) => Ok(Some(native.privacy()?)),
            _ => Ok(None),
        }
    }
}
async fn spawn_inner(
    runtime: &Runtime,
    workspace: &Path,
    deny: &[String],
    permission: &Permission,
    sink: EventSink,
    slots: Arc<tokio::sync::Semaphore>,
    mode: Mode,
) -> Result<Session> {
    let context = mode.context;
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let plain = mode.plain;
    #[cfg(feature = "integration")]
    let questions = mode.questions;
    let callbacks = context.as_ref().map(|context| context.scope.clone());
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let callbacks = plain
        .as_ref()
        .map(|context| context.scope.clone())
        .or(callbacks);
    let connection_id = uuid::Uuid::new_v4();
    let diagnostic_sink = sink.clone();
    let exit_sink = sink.clone();
    let sink = callbacks
        .as_ref()
        .map_or_else(|| sink.clone(), |scope| scope.sink(sink.clone()));
    let ttl = humantime::parse_duration(&runtime.idle_ttl).map_err(|_| Error::Configuration)?;
    if ttl.is_zero() {
        return Err(Error::Configuration);
    }
    let mut rules = vec![
        r"(?i)(^|/)(\.env(?:\.[^/]*)?|credentials)(/|$)".to_string(),
        r"(?i)(^|/)\.git/".to_string(),
    ];
    rules.extend_from_slice(deny);
    #[cfg(target_os = "macos")]
    let policy = Arc::new(if context.as_ref().is_some_and(|c| c.mac.is_some()) {
        Workspace::guest(workspace, &rules)?
    } else {
        Workspace::new(workspace, &rules)?
    });
    #[cfg(not(target_os = "macos"))]
    let policy = Arc::new(Workspace::new(workspace, &rules)?);
    let writable = matches!(permission, Permission::AutoApprove);
    let write_capable = writable || matches!(permission, Permission::RequireApproval);
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let plain_process = plain
        .as_ref()
        .map(|context| Process::PlainCustody(context.clone()));
    #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
    let plain_process: Option<Process> = None;
    let mut process = if let Some(process) = plain_process {
        process
    } else if let Some(context) = &context {
        #[cfg(any(windows, target_os = "linux"))]
        {
            Process::Native(Box::new(super::injected::spawn(context.clone()).await?))
        }
        #[cfg(target_os = "macos")]
        {
            Process::Mac(Box::new(
                super::macos_injected::spawn(context.mac.clone().ok_or(Error::Configuration)?)
                    .await?,
            ))
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = context;
            return Err(Error::Configuration);
        }
    } else {
        let mut command = Command::new(&runtime.command);
        command
            .args(&runtime.args)
            .current_dir(policy.root())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        #[cfg(unix)]
        command.process_group(0);
        Process::Plain(Box::new(command.spawn().map_err(|_| Error::Agent)?))
    };
    let pid = process.pid()?;
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    if let Some(context) = &plain {
        context.publish_spawn(&sink)?;
    } else {
        sink("process_spawned", json!({"pid":pid}))?;
    }
    #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
    sink("process_spawned", json!({"pid":pid}))?;
    #[cfg(target_os = "macos")]
    let privacy = process.privacy()?;
    let Transport {
        stdin,
        stdout,
        stderr,
    } = process.streams()?;
    // Injected helper stderr is its readonly credential, and the actual Agent
    // stderr is NUL. Only the unchanged plain path has a diagnostic pipe.
    let drain = stderr.map(|mut stderr| {
        tokio::spawn(async move {
            let mut bytes = [0u8; 8192];
            while matches!(stderr.read(&mut bytes).await,Ok(n) if n>0) {}
        })
    });
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let native_write_fence = context
        .as_ref()
        .map(|context| context.scope.write_fence(&context.database))
        .transpose()?
        .flatten();
    let capture = Arc::new(Mutex::new(Capture {
        sink: sink.clone(),
        text: String::new(),
        accumulate: false,
        session_id: None,
        failure: None,
        permission_handler: None,
        #[cfg(feature = "integration")]
        integration_write_fence: {
            #[cfg(windows)]
            {
                plain
                    .as_ref()
                    .map(|context| context.write_fence.clone())
                    .or(native_write_fence)
            }
            #[cfg(target_os = "linux")]
            {
                native_write_fence
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                None
            }
        },
        #[cfg(feature = "integration")]
        question_handler: None,
        #[cfg(feature = "integration")]
        question_replay: false,
        suspend: CancellationToken::new(),
        write_grants: std::collections::BTreeMap::new(),
    }));
    let updates = capture.clone();
    let permissions = policy.clone();
    let reads = policy.clone();
    let writes = policy.clone();
    let permission_capture = capture.clone();
    let write_capture = capture.clone();
    let stop = CancellationToken::new();
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let stop = plain
        .as_ref()
        .map(|context| context.stop.clone())
        .unwrap_or(stop);
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    if let Some(context) = &context {
        // Register before starting initialization, including connections that
        // fail or are abandoned before they can enter Pool.
        context.scope.bind_runtime_stop(stop.clone())?;
    }
    let mut initialization = SpawnCancellation {
        stop: stop.clone(),
        armed: true,
    };
    let foreground_stop = stop.clone();
    let driver_stop = stop.clone();
    let dead = Arc::new(AtomicBool::new(false));
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let dead = plain
        .as_ref()
        .map(|context| context.dead.clone())
        .unwrap_or(dead);
    let driver_dead = dead.clone();
    let update_stop = stop.clone();
    let update_dead = dead.clone();
    let exited = CancellationToken::new();
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let exited = plain
        .as_ref()
        .map(|context| context.stopped.clone())
        .unwrap_or(exited);
    let driver_exited = exited.clone();
    let (ready_tx, ready_rx) = oneshot::channel();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let cleanup_capture = capture.clone();
    let notification_scope = callbacks.clone();
    let permission_scope = callbacks.clone();
    let read_scope = callbacks.clone();
    let write_scope = callbacks.clone();
    #[cfg(feature = "integration")]
    let question_capture = capture.clone();
    #[cfg(feature = "integration")]
    let initialize_capture = capture.clone();
    #[cfg(feature = "integration")]
    let question_scope = callbacks.clone();
    let driver = async move {
        let initialized = Arc::new(AtomicBool::new(false));
        let initialized_request = initialized.clone();
        #[cfg(feature = "integration")]
        let transport = if questions {
            crate::integration::inner_question::transport(stdin, stdout)
        } else {
            agent_client_protocol::DynConnectTo::<Client>::new(ByteStreams::new(
                stdin.compat_write(),
                stdout.compat(),
            ))
        };
        #[cfg(not(feature = "integration"))]
        let transport = ByteStreams::new(stdin.compat_write(), stdout.compat());
        let builder = Client
            .v1()
            .on_receive_notification(
                async move |n: SessionNotification, _cx| {
                    let _callback = notification_scope.as_ref().map(|scope|scope.enter()).transpose().map_err(|_| protocol_error())?;
                    let wire = serde_json::to_value(&n).map_err(|_| protocol_error())?;
                    let mut turn = updates.lock().unwrap();
                    // Raw event persistence precedes every derived projection.
                    if turn.failure.is_some() {
                        return Err(protocol_error());
                    }
                    if let Err(error) = (turn.sink)("session_update", wire.clone()) {
                        turn.failure = Some(error);
                        update_dead.store(true, Ordering::Release);
                        update_stop.cancel();
                        return Err(protocol_error());
                    }
                    if turn.accumulate
                        && turn.session_id.as_deref() == Some(n.session_id.to_string().as_str())
                    {
                        if wire
                            .pointer("/update/sessionUpdate")
                            .and_then(Value::as_str)
                            == Some("agent_message_chunk")
                            && let Some(text) =
                                wire.pointer("/update/content/text").and_then(Value::as_str)
                        {
                            turn.text.push_str(text);
                        }
                        if let Err(error) =
                            (turn.sink)("node_progress", json!({"update":wire["update"]}))
                        {
                            turn.failure = Some(error);
                            update_dead.store(true, Ordering::Release);
                            update_stop.cancel();
                            return Err(protocol_error());
                        }
                    }
                    Ok(())
                },
                agent_client_protocol::on_receive_notification!(),
            )
            .on_receive_request(
                async move |r: RequestPermissionRequest, responder, _cx| {
                    let _callback = permission_scope.as_ref().map(|scope|scope.enter()).transpose().map_err(|_| protocol_error())?;
                    let v = serde_json::to_value(&r.tool_call).map_err(|_| protocol_error())?;
                    let locations = v.get("locations").and_then(Value::as_array);
                    let paths_ok = locations.is_some_and(|ls| {
                        !ls.is_empty()
                            && ls.iter().all(|l| {
                                l["path"]
                                    .as_str()
                                    .is_some_and(|p| permissions.check(Path::new(p)).is_ok())
                            })
                    });
                    let readonly = v["kind"] == "read" || v["kind"] == "search";
                    let allow_once=r.options.iter().find(|o|o.kind==PermissionOptionKind::AllowOnce);
                    let handler={
                        let capture=permission_capture.lock().unwrap();
                        if capture.session_id.as_deref()!=Some(r.session_id.to_string().as_str()) || !capture.accumulate {None}
                        else {capture.permission_handler.clone()}
                    };
                    let mut allow=paths_ok && (writable || readonly);
                    if paths_ok && !readonly && allow_once.is_some() && let Some(handler)=handler {
                        let mut paths=locations.unwrap().iter().map(|l|permissions.check(Path::new(l["path"].as_str().unwrap())).and_then(|p|p.strip_prefix(permissions.root()).map(|p|p.to_string_lossy().replace('\\',"/")).map_err(|_|Error::Workspace))).collect::<Result<Vec<_>>>().map_err(|_|protocol_error())?;
                        paths.sort();paths.dedup();
                        let mut kinds=r.options.iter().map(|o|serde_json::to_value(o.kind)).collect::<std::result::Result<Vec<_>,_>>().map_err(|_|protocol_error())?;
                        kinds.sort_by_key(Value::to_string);kinds.dedup();
                        let details=json!({"fingerprint_version":1,"kind":v["kind"],"paths":paths,"raw_input":v["rawInput"],"option_kinds":kinds});
                        match handler(&details) {
                            Ok(crate::permission::PermissionAction::Allow)=>{
                                allow=true;
                                let mut capture=permission_capture.lock().unwrap();
                                for path in locations.unwrap() {
                                    let checked=permissions.check(Path::new(path["path"].as_str().unwrap())).map_err(|_|protocol_error())?;
                                    let content_hash=if v["rawInput"]["path"].as_str().is_some_and(|p|permissions.check(Path::new(p)).ok().as_ref()==Some(&checked)) {
                                        v["rawInput"]["content"].as_str().map(|s|crate::event::digest(s.as_bytes()))
                                    }else{None};
                                    capture.write_grants.insert(checked,content_hash);
                                }
                            }
                            Ok(crate::permission::PermissionAction::Deny)=>allow=false,
                            Ok(crate::permission::PermissionAction::Suspend)=>{
                                allow=false;
                                permission_capture.lock().unwrap().suspend.cancel();
                            }
                            Err(error)=>{
                                allow=false;
                                permission_capture.lock().unwrap().failure=Some(error);
                            }
                        }
                    }
                    let choice = if allow && paths_ok {
                        r.options
                            .iter()
                            .find(|o| o.kind == PermissionOptionKind::AllowOnce)
                    } else {
                        None
                    };
                    let outcome = choice
                        .map(|o| {
                            RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(
                                o.option_id.clone(),
                            ))
                        })
                        .unwrap_or(RequestPermissionOutcome::Cancelled);
                    responder.respond(RequestPermissionResponse::new(outcome))
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_request(
                async move |r: ReadTextFileRequest, responder, _cx| {
                    let _callback = read_scope.as_ref().map(|scope|scope.enter()).transpose().map_err(|_| protocol_error())?;
                    let path = reads.check(&r.path).map_err(|_| protocol_error())?;
                    let content = std::fs::read_to_string(path).map_err(|_| protocol_error())?;
                    let content = if r.line.is_some() || r.limit.is_some() {
                        content
                            .lines()
                            .skip(r.line.unwrap_or(1).saturating_sub(1) as usize)
                            .take(r.limit.unwrap_or(u32::MAX) as usize)
                            .collect::<Vec<_>>()
                            .join("\n")
                    } else {
                        content
                    };
                    responder.respond(ReadTextFileResponse::new(content))
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_request(
                async move |r: WriteTextFileRequest, responder, _cx| {
                    let _callback = write_scope.as_ref().map(|scope|scope.enter()).transpose().map_err(|_| protocol_error())?;
                    let path = writes.check(&r.path).map_err(|_| protocol_error())?;
                    let mut capture=write_capture.lock().unwrap();
                    let dynamic=capture.permission_handler.is_some();
                    if dynamic && !writable {
                        if capture.session_id.as_deref()!=Some(r.session_id.to_string().as_str()) || !capture.accumulate {return Err(protocol_error());}
                        let grant=capture.write_grants.remove(&path).ok_or_else(protocol_error)?;
                        if grant.is_some_and(|hash|hash!=crate::event::digest(r.content.as_bytes())){return Err(protocol_error());}
                    } else if !writable {return Err(protocol_error());}
                    #[cfg(feature = "integration")]
                    let fence=capture.integration_write_fence.clone();
                    let write=||std::fs::write(path, r.content).map_err(|_| crate::Error::Agent);
                    #[cfg(feature = "integration")]
                    let result=if let Some(fence)=fence {fence.run(write)} else {write()};
                    #[cfg(not(feature = "integration"))]
                    let result=write();
                    result.map_err(|_|protocol_error())?;
                    responder.respond(WriteTextFileResponse::new())
                },
                agent_client_protocol::on_receive_request!(),
            )
;
        #[cfg(feature = "integration")]
        let builder = builder.on_receive_request(
            async move |request: agent_client_protocol::UntypedMessage, responder, _cx| {
                let _callback = question_scope
                    .as_ref()
                    .map(|s| s.enter())
                    .transpose()
                    .map_err(|_| protocol_error())?;
                let (response, pending) =
                    crate::integration::inner_question::dispatch(&question_capture, request)?;
                let result = responder.respond(response);
                if pending {
                    question_capture
                        .lock()
                        .map_err(|_| protocol_error())?
                        .suspend
                        .cancel();
                }
                result
            },
            agent_client_protocol::on_receive_request!(),
        );
        let connection =
            builder.connect_with(transport, move |cx: ConnectionTo<Agent>| async move {
                let capabilities = ClientCapabilities::new().fs(FileSystemCapabilities::new()
                    .read_text_file(true)
                    .write_text_file(write_capable));
                #[cfg(feature = "integration")]
                let capabilities = if questions {
                    capabilities.elicitation(
                        ElicitationCapabilities::new().form(ElicitationFormCapabilities::new()),
                    )
                } else {
                    capabilities
                };
                let init =
                    InitializeRequest::new(ProtocolVersion::V1).client_capabilities(capabilities);
                #[cfg(feature = "integration")]
                let init = if questions {
                    init.meta(serde_json::Map::from_iter([(
                        "acpflow/integration".into(),
                        json!({"v":1,"questionReplay":true}),
                    )]))
                } else {
                    init
                };
                let response = cx.send_request(init).block_task().await?;
                #[cfg(feature = "integration")]
                if questions {
                    let value = serde_json::to_value(&response)?;
                    let meta = &value["_meta"]["acpflow/integration"];
                    initialize_capture
                        .lock()
                        .map_err(|_| protocol_error())?
                        .question_replay =
                        meta["v"].as_u64() == Some(1) && meta["questionReplay"] == true;
                }
                #[cfg(not(feature = "integration"))]
                let _ = response;
                initialized_request.store(true, Ordering::Release);
                let _ = ready_tx.send(cx.clone());
                foreground_stop.cancelled().await;
                Ok(())
            });
        let owner_diagnostic = tokio::select! {
            result=connection=>super::diagnostic::Diagnostic::connection(
                &connection_id, initialized.load(Ordering::Acquire), result),
            result=process.wait()=>{
                driver_stop.cancel();
                super::diagnostic::Diagnostic::wait(&connection_id, &result)
            },
            _=driver_stop.cancelled()=>super::diagnostic::Diagnostic::stop(&connection_id),
        };
        driver_dead.store(true, Ordering::Release);
        let native_cleanup = match process {
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            Process::PlainCustody(context) => {
                if let Err(error) = context.finished(owner_diagnostic.clone()) {
                    cleanup_capture.lock().unwrap().failure = Some(error);
                }
                false // Only the external supervisor may persist native Closed.
            }
            #[cfg(target_os = "macos")]
            Process::Mac(native) => match (*native).finish().await {
                Ok(()) => true,
                Err(error) => {
                    cleanup_capture.lock().unwrap().failure = Some(error);
                    false
                }
            },
            #[cfg(any(windows, target_os = "linux"))]
            Process::Native(native) => {
                let result = (*native).finish().await;
                if let Err(error) = result {
                    cleanup_capture.lock().unwrap().failure = Some(error);
                    false
                } else {
                    true
                }
            }
            Process::Plain(mut child) => {
                if tokio::time::timeout(Duration::from_secs(1), child.wait())
                    .await
                    .is_err()
                {
                    #[cfg(windows)]
                    {
                        let _ = Command::new("taskkill")
                            .args(["/PID", &pid.to_string(), "/T", "/F"])
                            .creation_flags(0x08000000)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status()
                            .await;
                    }
                    #[cfg(unix)]
                    {
                        let _ = Command::new("kill")
                            .args(["-KILL", "--", &format!("-{pid}")])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status()
                            .await;
                    }
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                #[cfg(feature = "integration")]
                {
                    matches!(child.try_wait(), Ok(Some(_)))
                }
                #[cfg(not(feature = "integration"))]
                {
                    true
                }
            }
        };
        if let Some(drain) = drain {
            drain.abort();
            let _ = drain.await;
        }
        emit_exit(native_cleanup, pid, &owner_diagnostic, &exit_sink);
        driver_exited.cancel();
    };
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    if let Some(context) = &plain {
        context.start_worker(driver)?;
    } else {
        tokio::spawn(driver);
    }
    #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
    tokio::spawn(driver);
    let cx = match wait_ready(ready_rx).await {
        Ok(cx) => cx,
        Err(category) => {
            let diagnostic = super::diagnostic::Diagnostic::local(
                &connection_id,
                super::diagnostic::Phase::InitializeReady,
                category,
            );
            stop.cancel();
            #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
            if plain.is_none() {
                exited.cancelled().await;
            }
            #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
            exited.cancelled().await;
            super::diagnostic::resolve(
                &capture,
                callbacks.as_ref(),
                &diagnostic_sink,
                Some(&diagnostic),
            )?;
            return Err(Error::Agent);
        }
    };
    let native_nonce = context.as_ref().map(|context| context.nonce.clone());
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    let native_nonce = plain
        .as_ref()
        .map(|context| context.nonce.clone())
        .or(native_nonce);
    let session = Session {
        connection_id,
        #[cfg(feature = "test-hooks")]
        suspend_completed_response: AtomicBool::new(false),
        suspension_state: std::sync::atomic::AtomicU8::new(0),
        slots,
        cx,
        serial: AsyncMutex::new(()),
        id: Mutex::new(None),
        coordination: Mutex::new(None),
        namespace: crate::event::digest(
            {
                #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
                let plain_fingerprint = plain.as_ref().map(|context| context.fingerprint.clone());
                #[cfg(not(all(any(windows, target_os = "linux"), feature = "integration")))]
                let plain_fingerprint: Option<String> = None;
                if let Some(fingerprint) = plain_fingerprint {
                    fingerprint
                } else if let Some(context) = &context {
                    context.fingerprint(runtime, policy.root(), deny, permission)?
                } else {
                    crate::event::canonical_encode(&(
                        &runtime.command,
                        &runtime.args,
                        policy.root(),
                    ))?
                }
            }
            .as_bytes(),
        ),
        callbacks,
        native_nonce,
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        plain_custody: plain.clone(),
        #[cfg(target_os = "macos")]
        privacy,
        capture,
        dead,
        stop,
        exited,
        last_used: Mutex::new(Instant::now()),
        ttl,
        workspace: policy.session_root().to_path_buf(),
        pid,
    };
    initialization.armed = false;
    Ok(session)
}
