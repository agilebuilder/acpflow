//! Native inner question adapter. No retained responder or caller authority.
use super::question::{QuestionSchema, identifier, raw_value};
use crate::{Error, Result};
use agent_client_protocol::{Client, DynConnectTo, Lines, UntypedMessage};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

pub(crate) struct Form {
    pub question: String,
    pub logical: String,
    pub message: String,
    pub schema: Value,
}
pub(crate) enum Action {
    Pending,
    Answer {
        outcome: super::question_record::AnswerOutcome,
        data: Option<Value>,
    },
}
pub(crate) type Handler = Arc<dyn Fn(Form) -> Result<Action> + Send + Sync>;

/// Only the explicitly interactive pool selects this transport. Ordinary input
/// line behavior is the pinned SDK ByteStreams behavior; no new global Runtime
/// output cap is imposed. Native form bytes are checked before SDK Value/schema
/// conversion. No extra unbounded application queue or disk spool is created.
pub(crate) fn transport(
    stdin: Box<dyn AsyncWrite + Send + Unpin>,
    stdout: Box<dyn AsyncRead + Send + Unpin>,
) -> DynConnectTo<Client> {
    let incoming =
        futures_util::stream::try_unfold(BufReader::new(stdout), |mut input| async move {
            let mut line = String::new();
            if input.read_line(&mut line).await? == 0 {
                return Ok(None);
            }
            #[derive(Deserialize)]
            struct Probe {
                method: Option<String>,
            }
            let probe: Probe = serde_json::from_str(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid runtime frame"))?;
            if probe.method.as_deref() == Some("elicitation/create") {
                raw_value(line.as_bytes(), super::request::MAX_BODY_BYTES).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid question frame")
                })?;
            }
            Ok::<_, io::Error>(Some((line, input)))
        });
    let outgoing = futures_util::sink::unfold(stdin, |mut output, line: String| async move {
        output.write_all(line.as_bytes()).await?;
        output.write_all(b"\n").await?;
        output.flush().await?;
        Ok::<_, io::Error>(output)
    });
    DynConnectTo::new(Lines::new(outgoing, incoming))
}
fn form(value: &Value, session: &str) -> Result<Form> {
    let object = value.as_object().ok_or(Error::Transition)?;
    if object.keys().any(|k| {
        !matches!(
            k.as_str(),
            "mode" | "sessionId" | "toolCallId" | "message" | "requestedSchema" | "_meta"
        )
    }) || value["mode"] != "form"
        || value["sessionId"] != session
        || value
            .get("toolCallId")
            .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        return Err(Error::Transition);
    }
    let meta = value
        .pointer("/_meta/acpflow~1integration")
        .and_then(Value::as_object)
        .ok_or(Error::Transition)?;
    if meta.len() != 3 || meta.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(Error::Transition);
    }
    let question = meta
        .get("questionId")
        .and_then(Value::as_str)
        .filter(|v| identifier(v))
        .ok_or(Error::Transition)?;
    let logical = meta
        .get("logicalId")
        .and_then(Value::as_str)
        .filter(|v| identifier(v))
        .ok_or(Error::Transition)?;
    let message = value["message"].as_str().ok_or(Error::Transition)?;
    let schema = value.get("requestedSchema").ok_or(Error::Transition)?;
    QuestionSchema::new(schema, &[]).map_err(|_| Error::Transition)?;
    Ok(Form {
        question: question.into(),
        logical: logical.into(),
        message: message.into(),
        schema: schema.clone(),
    })
}
pub(crate) fn dispatch(
    capture: &Arc<Mutex<crate::acp::session::Capture>>,
    request: UntypedMessage,
) -> std::result::Result<(Value, bool), agent_client_protocol::Error> {
    if request.method != "elicitation/create" {
        return Err(agent_client_protocol::Error::new(
            -32601,
            "request_unsupported",
        ));
    }
    let (handler, session) = {
        let capture = capture
            .lock()
            .map_err(|_| agent_client_protocol::Error::internal_error())?;
        if !capture.question_replay || !capture.accumulate {
            return Err(agent_client_protocol::Error::new(
                -32601,
                "question_unsupported",
            ));
        }
        (
            capture
                .question_handler
                .clone()
                .ok_or_else(|| agent_client_protocol::Error::new(-32601, "question_unsupported"))?,
            capture
                .session_id
                .clone()
                .ok_or_else(agent_client_protocol::Error::invalid_params)?,
        )
    };
    let parsed = form(&request.params, &session)
        .map_err(|_| agent_client_protocol::Error::invalid_params())?;
    let action = handler(parsed).map_err(|e| {
        agent_client_protocol::Error::new(
            if matches!(e, Error::Conflict) {
                -32009
            } else {
                -32602
            },
            "question_refused",
        )
    })?;
    match action {
        Action::Pending => Ok((
            json!({"action":"cancel","_meta":{"acpflow/integration":{"v":1,"pending":true}}}),
            true,
        )),
        Action::Answer { outcome, data } => {
            let mut response = json!({"action":outcome});
            if let Some(data) = data {
                response["content"] = data;
            }
            Ok((response, false))
        }
    }
}
