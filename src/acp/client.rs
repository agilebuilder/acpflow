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
) -> Result<Session> {
    let ttl = humantime::parse_duration(&runtime.idle_ttl).map_err(|_| Error::Configuration)?;
    if ttl.is_zero() {
        return Err(Error::Configuration);
    }
    let mut rules = vec![
        r"(?i)(^|/)(\.env(?:\.[^/]*)?|credentials)(/|$)".to_string(),
        r"(?i)(^|/)\.git/".to_string(),
    ];
    rules.extend_from_slice(deny);
    let policy = Arc::new(Workspace::new(workspace, &rules)?);
    let writable = matches!(permission, Permission::AutoApprove);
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
    let mut child = command.spawn().map_err(|_| Error::Agent)?;
    let pid = child.id().ok_or(Error::Agent)?;
    sink("process_spawned", json!({"pid":pid}))?;
    let stdin = child.stdin.take().ok_or(Error::Agent)?;
    let stdout = child.stdout.take().ok_or(Error::Agent)?;
    let mut stderr = child.stderr.take().ok_or(Error::Agent)?;
    // Drain without retaining/logging potentially sensitive Agent diagnostics.
    let drain = tokio::spawn(async move {
        let mut bytes = [0u8; 8192];
        while matches!(stderr.read(&mut bytes).await,Ok(n) if n>0) {}
    });
    let capture = Arc::new(Mutex::new(Capture {
        sink: sink.clone(),
        text: String::new(),
        accumulate: false,
        session_id: None,
        failure: None,
    }));
    let updates = capture.clone();
    let permissions = policy.clone();
    let reads = policy.clone();
    let writes = policy.clone();
    let stop = CancellationToken::new();
    let mut initialization = SpawnCancellation {
        stop: stop.clone(),
        armed: true,
    };
    let foreground_stop = stop.clone();
    let driver_stop = stop.clone();
    let dead = Arc::new(AtomicBool::new(false));
    let driver_dead = dead.clone();
    let update_stop = stop.clone();
    let update_dead = dead.clone();
    let exited = CancellationToken::new();
    let driver_exited = exited.clone();
    let (ready_tx, ready_rx) = oneshot::channel();
    tokio::spawn(async move {
        let connection = Client
            .v1()
            .on_receive_notification(
                async move |n: SessionNotification, _cx| {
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
                    let choice = if paths_ok && (writable || readonly) {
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
                    if !writable {
                        return Err(protocol_error());
                    }
                    let path = writes.check(&r.path).map_err(|_| protocol_error())?;
                    std::fs::write(path, r.content).map_err(|_| protocol_error())?;
                    responder.respond(WriteTextFileResponse::new())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .connect_with(
                ByteStreams::new(stdin.compat_write(), stdout.compat()),
                move |cx: ConnectionTo<Agent>| async move {
                    let init = InitializeRequest::new(ProtocolVersion::V1).client_capabilities(
                        ClientCapabilities::new().fs(FileSystemCapabilities::new()
                            .read_text_file(true)
                            .write_text_file(writable)),
                    );
                    cx.send_request(init).block_task().await?;
                    let _ = ready_tx.send(cx.clone());
                    foreground_stop.cancelled().await;
                    Ok(())
                },
            );
        tokio::select! {
            _=connection=>{},
            _=child.wait()=>{driver_stop.cancel();},
            _=driver_stop.cancelled()=>{},
        }
        driver_dead.store(true, Ordering::Release);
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
        drain.abort();
        let _ = drain.await;
        let _ = sink("process_exit", json!({"pid":pid}));
        driver_exited.cancel();
    });
    let cx = match tokio::time::timeout(Duration::from_secs(30), ready_rx).await {
        Ok(Ok(cx)) => cx,
        _ => {
            stop.cancel();
            exited.cancelled().await;
            return Err(Error::Agent);
        }
    };
    let session = Session {
        cx,
        serial: AsyncMutex::new(()),
        id: Mutex::new(None),
        coordination: Mutex::new(None),
        namespace: crate::event::digest(
            crate::event::canonical_encode(&(&runtime.command, &runtime.args, policy.root()))?
                .as_bytes(),
        ),
        capture,
        dead,
        stop,
        exited,
        last_used: Mutex::new(Instant::now()),
        ttl,
        workspace: policy.root().to_path_buf(),
        pid,
    };
    initialization.armed = false;
    Ok(session)
}
