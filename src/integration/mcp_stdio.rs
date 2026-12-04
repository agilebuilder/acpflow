//! Bounded JSON-lines MCP transport. Stdout contains protocol responses only.
use super::{mcp, profile::LaunchProfile};
use crate::{Error, Result};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_BYTES: usize = 1024 * 1024;
const VERSION: &str = "2025-11-25";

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
/// Current implementation admits the noninteractive Code profile only.
pub async fn run(
    profile: &Path,
    input: impl AsyncRead + Unpin + Send + 'static,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let profile = LaunchProfile::open(profile)?;
    let (mut api, caller) = profile.connect()?;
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
    let mut active: Option<(Value, mcp::Driver)> = None;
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
                    let (id, mut driver) = active.take().ok_or(Error::Corrupt)?;
                    let operation = driver.operation_id.clone();
                    let _ = tokio::time::timeout(Duration::from_secs(30), driver.stop()).await;
                    send(&mut output, json!({"jsonrpc":"2.0","id":id,"result":mcp::pending(&operation)?})).await?;
                }
                result = async {
                    match active.as_mut() {
                        Some((_, driver)) => driver.result().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (id, mut driver) = active.take().ok_or(Error::Corrupt)?;
                    api.store.consistent_read(|store| caller.check(&store.connection, None))?;
                    let response = match result {
                        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                        Err(_) => {
                            let _ = tokio::time::timeout(Duration::from_secs(30), driver.stop()).await;
                            json!({"jsonrpc":"2.0","id":id,"result":mcp::pending(&driver.operation_id)?})
                        }
                    };
                    send(&mut output, response).await?;
                }
                next = receive.recv() => {
                    let Some(bytes) = next.transpose()?.flatten() else { return Ok(()); };
                    let request: Value = match super::mcp_json::parse(&bytes) {
                        Ok(value) => value,
                        Err(_) => { send(&mut output, error(Value::Null,-32700,"parse_error")).await?; continue; }
                    };
                    let id = request.get("id").cloned();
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
                            let (_, mut driver) = active.take().ok_or(Error::Corrupt)?;
                            let _ = tokio::time::timeout(Duration::from_secs(30), driver.stop()).await;
                        }
                        continue;
                    }
                    let Some(id) = id else { continue; };
                    let response = match method {
                        "initialize" if !negotiated && request["params"]["protocolVersion"] == VERSION => {
                            negotiated = true;
                            json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":VERSION,
                                "capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"acpflow","version":env!("CARGO_PKG_VERSION")}}})
                        }
                        "ping" if negotiated => json!({"jsonrpc":"2.0","id":id,"result":{}}),
                        "tools/list" if initialized && request.get("params").is_none_or(|params| params.as_object().is_some_and(|object|object.is_empty())) => match mcp::tools(&api,&caller,profile.catalog()) {
                            Ok(tools) => json!({"jsonrpc":"2.0","id":id,"result":{"tools":tools}}),
                            Err(_) => error(id,-32000,"catalog_unavailable"),
                        },
                        "tools/call" if initialized && active.is_none() && request["params"].as_object().is_some_and(|params|
                            params.len()==2 && params.contains_key("name") && params.contains_key("arguments")) => {
                            match mcp::start(&mut api,&caller,profile.catalog(),request["params"]["name"].as_str().unwrap_or(""),
                                &request["params"]["arguments"],profile.worker()) {
                                Ok(mcp::Call::Ready(result)) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                                Ok(mcp::Call::Running(driver)) => {
                                    active_params = request["params"].clone();
                                    active = Some((id,driver));
                                    deadline.as_mut().reset(tokio::time::Instant::now()+Duration::from_secs(300));
                                    continue;
                                }
                                Err(_) => error(id,-32602,"tool_call_refused"),
                            }
                        }
                        "tools/call" if initialized && active.is_some() && request["params"] == active_params => {
                            let operation=&active.as_ref().ok_or(Error::Corrupt)?.1.operation_id;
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
    if let Some((_, mut driver)) = active {
        let _ = tokio::time::timeout(Duration::from_secs(30), driver.stop()).await;
    }
    outcome
}
