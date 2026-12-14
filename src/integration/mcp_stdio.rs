//! Bounded JSON-lines MCP transport. Stdout contains protocol responses only.
use super::{mcp, profile::LaunchProfile};
use crate::{Error, Result};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_BYTES: usize = 1024 * 1024;
const VERSION: &str = "2025-11-25";
const MAX_CUSTODY: usize = 8;

#[derive(Default)]
struct Connection {
    #[cfg(target_os = "linux")]
    linux: Option<Arc<super::plain_local::LinuxPlainSession>>,
}

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "mcp_marked_uncertainty_independent.rs"]
mod mcp_marked_uncertainty_independent;

fn retain(retired: &mut Vec<mcp::Driver>, driver: mcp::Driver) {
    if driver.retains_lock() {
        // There is only one active driver. Admission below reserves the next
        // slot before creating it, so retirement never exceeds eight owners.
        retired.push(driver);
    }
}

fn call_params(value: &Value) -> bool {
    value.as_object().is_some_and(|params| {
        params.contains_key("name")
            && params.contains_key("arguments")
            && params
                .keys()
                .all(|key| matches!(key.as_str(), "name" | "arguments" | "_meta"))
            && params.get("_meta").is_none_or(Value::is_object)
    })
}

fn list_params(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.as_object().is_some_and(|params| {
            params.keys().all(|key| key == "_meta")
                && params.get("_meta").is_none_or(Value::is_object)
        })
    })
}

fn call_identity(params: &Value) -> Value {
    // Hop metadata cannot change admission identity or operation ownership.
    json!({"name":params["name"],"arguments":params["arguments"]})
}

fn initialize_params(value: &Value) -> bool {
    value["protocolVersion"]
        .as_str()
        .is_some_and(|version| !version.is_empty())
        && value["capabilities"].is_object()
        && value["clientInfo"]["name"].is_string()
        && value["clientInfo"]["version"].is_string()
}

async fn frame(input: &mut (impl AsyncRead + Unpin)) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0];
        if input.read(&mut byte).await.map_err(|_| Error::Storage)? == 0 {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(Error::Configuration)
            };
        }
        if byte[0] == b'\n' {
            return Ok(Some(bytes));
        }
        if bytes.len() == MAX_BYTES {
            return Err(Error::Configuration);
        }
        bytes.push(byte[0]);
    }
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

async fn send(output: &mut (impl AsyncWrite + Unpin), response: Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(&response).map_err(|_| Error::Configuration)?;
    if bytes.len() > MAX_BYTES {
        if response.get("method").is_some() {
            return Err(Error::Configuration);
        }
        let fallback = match response
            .pointer("/result/structuredContent/operationId")
            .and_then(Value::as_str)
        {
            Some(operation) => json!({"jsonrpc":"2.0","id":response["id"],
                "result":mcp::failure(operation,"output_too_large")?}),
            None => error(response["id"].clone(), -32000, "output_too_large"),
        };
        bytes = serde_json::to_vec(&fallback).map_err(|_| Error::Configuration)?;
    }
    // An adversarial request ID can also make the fixed error too large.
    // Preserve the hard frame bound instead of truncating an opaque RPC ID.
    if bytes.len() > MAX_BYTES {
        return Err(Error::Configuration);
    }
    bytes.push(b'\n');
    tokio::time::timeout(Duration::from_secs(30), async {
        output.write_all(&bytes).await?;
        output.flush().await
    })
    .await
    .map_err(|_| Error::Busy)?
    .map_err(|_| Error::Storage)
}

/// One active call per stdio connection; no task, sampling or remote resources.
/// Forms are negotiated independently of any ACP Runtime capabilities.
pub async fn run(
    profile: &Path,
    input: impl AsyncRead + Unpin + Send + 'static,
    output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let profile = LaunchProfile::open(profile)?;
    let (api, caller) = profile.connect()?;
    serve(
        profile,
        api,
        Arc::new(caller),
        Connection::default(),
        input,
        output,
    )
    .await
}

/// Explicit local host declaration. No capable Integration or Controller leaves
/// this whole-transport entry point; the v1 profile alone grants no native host.
pub async fn run_with_plain_host(
    profile: &Path,
    host: &Path,
    input: impl AsyncRead + Unpin + Send + 'static,
    output: impl AsyncWrite + Unpin,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (profile, session) =
            super::profile::LinuxPlainLaunchProfile::open(profile, host)?.into_mcp()?;
        let (api, caller) = session.mcp_context()?;
        serve(
            profile,
            api,
            caller,
            Connection {
                linux: Some(Arc::new(session)),
            },
            input,
            output,
        )
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (profile, host) = LaunchProfile::open_with_plain_host(profile, host)?;
        let (api, caller) = profile.connect_with_plain_host(&host)?;
        serve(
            profile,
            api,
            Arc::new(caller),
            Connection::default(),
            input,
            output,
        )
        .await
    }
}

async fn serve(
    profile: LaunchProfile,
    mut api: super::facade::Integration,
    caller: Arc<super::facade::Caller>,
    connection: Connection,
    input: impl AsyncRead + Unpin + Send + 'static,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let (prompts, mut prompt_receive) = tokio::sync::mpsc::channel::<super::mcp_form::Prompt>(1);
    let mut pending_form: Option<(String, tokio::sync::oneshot::Sender<Value>)> = None;
    let mut form_sequence = 0_u64;
    let (sender, mut receive) = tokio::sync::mpsc::channel(32);
    let reader = tokio::spawn(async move {
        let mut input = tokio::io::BufReader::new(input);
        loop {
            let next = frame(&mut input).await;
            let end = !matches!(&next, Ok(Some(_)));
            if sender.send(next).await.is_err() || end {
                break;
            }
        }
    });
    let mut initialized = false;
    let mut negotiated = false;
    let mut forms = false;
    let mut active: Option<(Value, mcp::Driver)> = None;
    let mut retired: Vec<mcp::Driver> = Vec::new();
    let mut active_params = Value::Null;
    let deadline = tokio::time::sleep(Duration::from_secs(300));
    tokio::pin!(deadline);
    let mut authorization = tokio::time::interval(Duration::from_millis(250));
    let outcome = async {
        loop {
            tokio::select! {
                biased;
                _ = authorization.tick() => {
                    api.store.consistent_read(|store| caller.check(&store.connection, None))?;
                }
                _ = &mut deadline, if active.is_some() => {
                    pending_form=None;
                    let (id, mut driver) = active.take().ok_or(Error::Corrupt)?;
                    let operation = driver.operation_id.clone();
                    let _ = tokio::time::timeout(Duration::from_secs(30), driver.stop()).await;
                    retain(&mut retired,driver);
                    api.store.consistent_read(|store|caller.check(&store.connection,None))?;
                    let result=mcp::terminal_result(&api,&caller,&operation)?
                        .unwrap_or(mcp::pending(&operation)?);
                    send(&mut output, json!({"jsonrpc":"2.0","id":id,"result":result})).await?;
                }
                result = async {
                    match active.as_mut() {
                        Some((_, driver)) => driver.result().await,
                        None => std::future::pending().await,
                    }
                } => {
                    pending_form=None;
                    let (id, mut driver) = active.take().ok_or(Error::Corrupt)?;
                    let operation=driver.operation_id.clone();
                    let observe=driver.needs_completed_observation();
                    if result.is_err() || driver.retains_lock() {
                        let _ = tokio::time::timeout(Duration::from_secs(30),driver.stop()).await;
                    }
                    retain(&mut retired,driver);
                    if api.inspect(&caller,&operation).is_err() {
                        return Err(Error::PermissionDenied);
                    }
                    let response = match result {
                        _ if observe => {
                            let result=mcp::terminal_result(&api,&caller,&operation)?
                                .unwrap_or(mcp::pending(&operation)?);
                            json!({"jsonrpc":"2.0","id":id,"result":result})
                        }
                        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                        Err(_) => {
                            let result=mcp::terminal_result(&api,&caller,&operation)?
                                .unwrap_or(mcp::pending(&operation)?);
                            json!({"jsonrpc":"2.0","id":id,"result":result})
                        }
                    };
                    send(&mut output, response).await?;
                }
                prompt = prompt_receive.recv(), if active.is_some() => {
                    let prompt=prompt.ok_or(Error::Busy)?;
                    if !active.as_ref().is_some_and(|(_,driver)|driver.operation_id==prompt.operation && driver.epoch()==prompt.epoch) {
                        // A queued prompt from an aborted actor cannot become
                        // an interaction for a later call on this connection.
                        continue;
                    }
                    if pending_form.is_some() { return Err(Error::Busy); }
                    api.inspect(&caller,&prompt.operation)?;
                    let id=format!("server_form_{form_sequence}");
                    form_sequence=form_sequence.checked_add(1).ok_or(Error::Busy)?;
                    send(&mut output,json!({"jsonrpc":"2.0","id":id,"method":"elicitation/create","params":prompt.params})).await?;
                    pending_form=Some((id,prompt.reply));
                }
                next = receive.recv() => {
                    let Some(bytes) = next.transpose()?.flatten() else { return Ok(()); };
                    let request: Value = match super::mcp_json::parse(&bytes) {
                        Ok(value) => value,
                        Err(_) => { send(&mut output, error(Value::Null,-32700,"parse_error")).await?; continue; }
                    };
                    let id = request.get("id").cloned();
                    if request.get("method").is_none() && request["jsonrpc"]=="2.0" {
                        if pending_form.as_ref().is_some_and(|(form,_)|id.as_ref().is_some_and(|id|id.as_str()==Some(form.as_str()))) {
                            let (_,reply)=pending_form.take().ok_or(Error::Corrupt)?;
                            let valid=request.as_object().is_some_and(|object|object.len()==3 && object.contains_key("result"));
                            let _=reply.send(if valid {request["result"].clone()} else {Value::Null});
                        }
                        // Unknown, duplicate and late server-request replies create no authority.
                        continue;
                    }
                    let method = request.get("method").and_then(Value::as_str);
                    if request["jsonrpc"] != "2.0" || method.is_none() || !request.is_object()
                        || request.as_object().is_some_and(|object| object.keys().any(|key| !matches!(key.as_str(),"jsonrpc"|"id"|"method"|"params")))
                        || request.get("params").is_some_and(|params| !params.is_object())
                        || id.as_ref().is_some_and(|id| !(id.is_string() || id.as_i64().is_some())) {
                        send(&mut output, error(Value::Null,-32600,"invalid_request")).await?; continue;
                    }
                    let method = method.ok_or(Error::Configuration)?;
                    if method == "notifications/initialized" && id.is_none() && negotiated {
                        initialized = true; continue;
                    }
                    if method == "notifications/cancelled" && id.is_none() {
                        if active.as_ref().is_some_and(|(id,_)| *id == request["params"]["requestId"]) {
                            pending_form=None;
                            let (_, mut driver) = active.take().ok_or(Error::Corrupt)?;
                            let _ = tokio::time::timeout(Duration::from_secs(30), driver.stop()).await;
                            retain(&mut retired,driver);
                        }
                        continue;
                    }
                    let Some(id) = id else { continue; };
                    let response = match method {
                        "initialize" if !negotiated && initialize_params(&request["params"]) => {
                            negotiated = true;
                            forms=super::mcp_form::supports(&request["params"]["capabilities"]);
                            json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":VERSION,
                                "capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"acpflow","version":env!("CARGO_PKG_VERSION")}}})
                        }
                        "initialize" if !negotiated => error(id,-32602,"invalid_initialize_params"),
                        "ping" if negotiated => json!({"jsonrpc":"2.0","id":id,"result":{}}),
                        "tools/list" if initialized && list_params(request.get("params")) => {
                            let listed = {
                                #[cfg(target_os = "linux")]
                                { if let Some(session) = &connection.linux { session.mcp_tools(forms) } else { mcp::tools_for(&api,&caller,profile.catalog(),forms) } }
                                #[cfg(not(target_os = "linux"))]
                                { mcp::tools_for(&api,&caller,profile.catalog(),forms) }
                            };
                            match listed {
                                Ok(tools) => json!({"jsonrpc":"2.0","id":id,"result":{"tools":tools}}),
                                Err(_) => error(id,-32000,"catalog_unavailable"),
                            }
                        },
                        "tools/call" if initialized && active.is_none() && call_params(&request["params"]) => {
                            if retired.len()>=MAX_CUSTODY {
                                let replayed = {
                                    #[cfg(target_os = "linux")]
                                    { if let Some(session) = &connection.linux {
                                        mcp::replay_linux(session,&api,&caller,request["params"]["name"].as_str().unwrap_or(""),&request["params"]["arguments"],forms)
                                    } else { mcp::replay_for(&api,&caller,profile.catalog(),request["params"]["name"].as_str().unwrap_or(""),&request["params"]["arguments"],forms) } }
                                    #[cfg(not(target_os = "linux"))]
                                    { mcp::replay_for(&api,&caller,profile.catalog(),request["params"]["name"].as_str().unwrap_or(""),&request["params"]["arguments"],forms) }
                                };
                                let response=match replayed {
                                    Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                                    Err(_) => error(id,-32000,"busy"),
                                };
                                send(&mut output,response).await?;
                                continue;
                            }
                            let broker=forms.then(||super::mcp_form::Broker {caller:caller.clone(),prompts:prompts.clone()});
                            let started = {
                                #[cfg(target_os = "linux")]
                                { if let Some(session) = &connection.linux {
                                    mcp::start_linux(session,&api,&caller,request["params"]["name"].as_str().unwrap_or(""),&request["params"]["arguments"],broker)
                                } else {
                                    mcp::start_for(&mut api,&caller,profile.catalog(),request["params"]["name"].as_str().unwrap_or(""),&request["params"]["arguments"],profile.worker(),broker).await
                                } }
                                #[cfg(not(target_os = "linux"))]
                                { mcp::start_for(&mut api,&caller,profile.catalog(),request["params"]["name"].as_str().unwrap_or(""),&request["params"]["arguments"],profile.worker(),broker).await }
                            };
                            match started {
                                Ok(mcp::Call::Ready(result)) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                                Ok(mcp::Call::Running(driver)) => {
                                    active_params = call_identity(&request["params"]);
                                    active = Some((id,driver));
                                    deadline.as_mut().reset(tokio::time::Instant::now()+Duration::from_secs(300));
                                    continue;
                                }
                                Err(_) => error(id,-32602,"tool_call_refused"),
                            }
                        }
                        "tools/call" if initialized && active.is_some() && call_params(&request["params"]) && call_identity(&request["params"]) == active_params => {
                            let operation=&active.as_ref().ok_or(Error::Corrupt)?.1.operation_id;
                            api.inspect(&caller,operation)?;
                            json!({"jsonrpc":"2.0","id":id,"result":mcp::pending(operation)?})
                        }
                        "tools/call" if initialized && active.is_some() => error(id,-32000,"busy"),
                        "tools/call" if initialized => error(id,-32602,"invalid_params"),
                        _ => error(id,-32601,"method_unavailable"),
                    };
                    send(&mut output,response).await?;
                }
            }
        }
    }.await;
    reader.abort();
    let _ = reader.await;
    if let Some((_, driver)) = active {
        retired.push(driver);
    }
    // Fence every incurred owner synchronously, then make exactly one explicit
    // close attempt per owner within one shared deadline. A Linux session also
    // owns prefixes from failed Start calls that returned no Driver.
    for driver in &mut retired {
        driver.prepare_connection_close();
    }
    #[cfg(target_os = "linux")]
    if let Some(session) = &connection.linux {
        session.fence();
        if !matches!(
            tokio::time::timeout(Duration::from_secs(30), session.close_mcp()).await,
            Ok(Ok(()))
        ) {
            // No success/exit can abandon the original failed-create prefix or
            // native keeper. Remain cleanup-only without retrying business or
            // repeatedly issuing close after an uncertain attempt.
            std::future::pending::<()>().await;
        }
        return outcome;
    }
    let _ = tokio::time::timeout(
        Duration::from_secs(30),
        futures_util::future::join_all(retired.iter_mut().map(mcp::Driver::stop)),
    )
    .await;
    #[cfg(not(target_os = "linux"))]
    let _ = connection;
    outcome
}
