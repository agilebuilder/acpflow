//! Deterministic protocol peer for destructive tests. No network/model calls.
use agent_client_protocol::{
    Agent, Client, Error, Stdio,
    v1::{ConnectionTo, schema::*},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let cancellations = Arc::new(Mutex::new(HashMap::<String, CancellationToken>::new()));
    let cancel = cancellations.clone();
    Agent.v1()
        .on_receive_request(async |r:InitializeRequest,responder,_cx| {
            if std::env::args().any(|a|a=="--slow-init") {
                std::fs::write("initializing",b"ready").map_err(|_|Error::internal_error())?;
                tokio::time::sleep(Duration::from_secs(120)).await;
            }
            responder.respond(InitializeResponse::new(r.protocol_version))
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async |r:NewSessionRequest,responder,_cx| {
            if std::env::args().any(|a|a=="--slow-open") {
                std::fs::write("opening-new",b"ready").map_err(|_|Error::internal_error())?;
                tokio::time::sleep(Duration::from_secs(120)).await;
            }
            let id=if std::env::args().any(|a|a=="--same-id"){"same-local-id".to_string()}else{format!("test-{}",std::process::id())};
            std::fs::write(r.cwd.join(&id),b"session").map_err(|_|Error::internal_error())?;
            responder.respond(NewSessionResponse::new(id))
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async |r:ResumeSessionRequest,responder,_cx| {
            if std::env::args().any(|a|a=="--slow-open") {
                std::fs::write("opening-resume",b"ready").map_err(|_|Error::internal_error())?;
                tokio::time::sleep(Duration::from_secs(120)).await;
            }
            if !r.cwd.join(r.session_id.to_string()).is_file(){return Err(Error::new(-32002,"Session not found"));}
            responder.respond(ResumeSessionResponse::new())
        },agent_client_protocol::on_receive_request!())
        .on_receive_notification(async move |r:CancelNotification,_cx| {
            if let Some(token)=cancel.lock().unwrap().get(&r.session_id.to_string()){token.cancel();}
            Ok(())
        },agent_client_protocol::on_receive_notification!())
        .on_receive_request(async move |r:PromptRequest,responder,cx:ConnectionTo<Client>| {
            let work_cx=cx.clone();
            let cancellations=cancellations.clone();
            cx.spawn(async move {
            let cx=work_cx;
            let input=r.prompt.iter().filter_map(|c|match c{ContentBlock::Text(t)=>Some(t.text.as_str()),_=>None}).collect::<String>();
            if input=="TEST_ENV_PROBE" || input=="TEST_ENV_STREAM" {
                let value=std::env::var("ACPFLOW_FIXTURE_TOKEN").unwrap_or_default();
                if input=="TEST_ENV_STREAM" {
                    for character in value.chars() {
                        cx.send_notification(SessionNotification::new(r.session_id.clone(),SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(character.to_string()))))))?;
                    }
                } else {
                    let ok=value=="public-native-context-value";
                    cx.send_notification(SessionNotification::new(r.session_id.clone(),SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(format!("env_ok={ok}")))))))?;
                }
                return responder.respond(PromptResponse::new(StopReason::EndTurn).usage(Usage::new(8,2,3)));
            }
            if input.contains("TEST_PERMISSION") {
                let path=std::env::current_dir().map_err(|_|Error::internal_error())?.join(if input.contains("TEST_PERMISSION_ESCAPE"){ "../outside.txt" }else{"approved.txt"});
                let tool:ToolCallUpdate=serde_json::from_value(serde_json::json!({"toolCallId":format!("call-{}-{:?}",std::process::id(),std::time::SystemTime::now()),"kind":"edit","title":"edit test file","locations":[{"path":path}],"rawInput":{"path":path,"content":"approved content"}})).map_err(|_|Error::internal_error())?;
                let permission=cx.send_request(RequestPermissionRequest::new(r.session_id.clone(),tool,vec![PermissionOption::new("once","Allow once",PermissionOptionKind::AllowOnce)])).block_task().await?;
                if !matches!(permission.outcome,RequestPermissionOutcome::Selected(_)) {
                    return responder.respond(PromptResponse::new(StopReason::Cancelled));
                }
                let first=cx.send_request(WriteTextFileRequest::new(r.session_id.clone(),path.clone(),"approved content")).block_task().await.is_ok();
                let second=cx.send_request(WriteTextFileRequest::new(r.session_id.clone(),path,"second write")).block_task().await.is_ok();
                cx.send_notification(SessionNotification::new(r.session_id,SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(format!("first={first},second={second}")))))))?;
                return responder.respond(PromptResponse::new(StopReason::EndTurn));
            }
            if let Some(path)=input.strip_prefix("read:") {
                let result=cx.send_request(ReadTextFileRequest::new(r.session_id.clone(),path)).block_task().await;
                let text=match result {Ok(r)=>r.content,Err(_)=>"DENIED".into()};
                cx.send_notification(SessionNotification::new(r.session_id,SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(text))))))?;
                return responder.respond(PromptResponse::new(StopReason::EndTurn));
            }
            if let Some(path)=input.strip_prefix("write:") {
                let result=cx.send_request(WriteTextFileRequest::new(r.session_id.clone(),path,"written")).block_task().await;
                cx.send_notification(SessionNotification::new(r.session_id,SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(if result.is_ok(){"WRITTEN"}else{"DENIED"}))))))?;
                return responder.respond(PromptResponse::new(StopReason::EndTurn));
            }
            if input=="die"{std::process::exit(17);}
            if input.contains("TEST_DIE_ONCE")&&!std::path::Path::new("died-once").exists(){std::fs::write("died-once",b"once").map_err(|_|Error::internal_error())?;std::process::exit(17);}
            if input.contains("TEST_EFFECT") {
                let path=std::env::current_dir().map_err(|_|Error::internal_error())?.join("effect.txt");
                if path.is_file()&&input.contains("acpflow-recovery-summary:v1")&&input.contains("effect.txt") {
                    std::fs::write("summary-observed",b"yes").map_err(|_|Error::internal_error())?;
                }else{
                    let count=std::fs::read_to_string(&path).ok().and_then(|s|s.parse::<u32>().ok()).unwrap_or(0)+1;
                    std::fs::write(&path,count.to_string()).map_err(|_|Error::internal_error())?;
                }
                let tool=ToolCall::new("effect","write effect").kind(ToolKind::Edit).status(ToolCallStatus::Completed).locations(vec![ToolCallLocation::new(path)]);
                cx.send_notification(SessionNotification::new(r.session_id.clone(),SessionUpdate::ToolCall(tool)))?;
            }
            let token=CancellationToken::new();
            cancellations.lock().unwrap().insert(r.session_id.to_string(),token.clone());
            let marker=std::env::current_dir().unwrap().join("order");
            use std::io::Write;
            let mut file=std::fs::OpenOptions::new().create(true).append(true).open(&marker).map_err(|_|Error::internal_error())?;
            file.write_all(format!("start:{input}\n").as_bytes()).map_err(|_|Error::internal_error())?;
            if input=="TEST_ENV_WAIT" {
                let ok=std::env::var("ACPFLOW_FIXTURE_TOKEN").ok().as_deref()==Some("public-native-context-value");
                std::fs::write(std::env::current_dir().map_err(|_|Error::internal_error())?.join("secret-env-confirmed"),if ok {b"true".as_slice()}else{b"false".as_slice()}).map_err(|_|Error::internal_error())?;
            }
            if input=="wait"||input=="TEST_ENV_WAIT"||input.starts_with("slow") {
                tokio::select! {
                    _=token.cancelled()=>{writeln!(file,"cancel").map_err(|_|Error::internal_error())?;return responder.respond(PromptResponse::new(StopReason::Cancelled));},
                    _=tokio::time::sleep(if input=="wait"||input=="TEST_ENV_WAIT"{Duration::from_secs(120)}else{Duration::from_millis(200)})=>{},
                }
            }
            let reply=if input.contains("TEST_READY"){vec!["```json\n{\"verdict\":\"ready\",\"conditions_met\":true,\"reasons\":[]}\n```"]}else if input.contains("TEST_REJECT"){vec!["```json\n{\"verdict\":\"rejected\",\"conditions_met\":false,\"reasons\":[\"incomplete\"]}\n```"]}else{vec!["hello ","world"]};
            for text in reply {
                cx.send_notification(SessionNotification::new(r.session_id.clone(),SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(text))))))?;
            }
            file.write_all(format!("end:{input}\n").as_bytes()).map_err(|_|Error::internal_error())?;
            responder.respond(PromptResponse::new(StopReason::EndTurn).usage(Usage::new(18,3,5).cached_read_tokens(7).cached_write_tokens(3)))
            })?;
            Ok(())
        },agent_client_protocol::on_receive_request!())
        .connect_to(Stdio::new()).await
}
