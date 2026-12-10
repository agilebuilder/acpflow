//! Form replies are data; only the existing sealed Control may decide a wait.
use super::{
    facade::{Caller, Integration},
    live::LiveController,
    request::Request,
};
use crate::{Error, Result, state::FlowStatus};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{mpsc, oneshot};

pub(crate) struct Prompt {
    pub operation: String,
    pub epoch: u64,
    pub params: Value,
    pub reply: oneshot::Sender<Value>,
}

pub(crate) struct Broker {
    pub caller: Arc<Caller>,
    pub prompts: mpsc::Sender<Prompt>,
}

pub(crate) fn supports(capabilities: &Value) -> bool {
    let Some(elicitation) = capabilities.get("elicitation").and_then(Value::as_object) else {
        return false;
    };
    // The pinned MCP version defines an empty elicitation object as form-only.
    elicitation.is_empty()
        || elicitation
            .get("form")
            .is_some_and(|form| form.as_object().is_some_and(|object| object.is_empty()))
}

fn request(value: Value) -> Result<Request> {
    Request::parse(&serde_json::to_vec(&value).map_err(|_| Error::Configuration)?)
        .map_err(|_| Error::Configuration)
}

fn accepted(result: &Value) -> Result<(&str, Option<&str>)> {
    let object = result.as_object().ok_or(Error::Configuration)?;
    if result["action"] != "accept" {
        return Err(Error::AwaitingHuman);
    }
    if !object.contains_key("content")
        || object
            .keys()
            .any(|key| !matches!(key.as_str(), "action" | "content" | "_meta"))
        || object.get("_meta").is_some_and(|meta| !meta.is_object())
    {
        return Err(Error::Configuration);
    }
    let content = result["content"].as_object().ok_or(Error::Configuration)?;
    if content.is_empty()
        || content.len() > 2
        || content
            .keys()
            .any(|key| !matches!(key.as_str(), "decision" | "comment"))
    {
        return Err(Error::Configuration);
    }
    let decision = match result["content"]["decision"].as_str() {
        Some(decision @ ("approve" | "reject")) => decision,
        _ => return Err(Error::Configuration),
    };
    let comment = content
        .get("comment")
        .map(|value| value.as_str().ok_or(Error::Configuration))
        .transpose()?;
    if comment.is_some_and(|comment| comment.len() > 4096) {
        return Err(Error::Configuration);
    }
    Ok((decision, comment))
}

fn pending(
    api: &Integration,
    caller: &Caller,
    operation: &str,
    questions: bool,
) -> Result<(
    Vec<super::interaction::ApprovalView>,
    Vec<super::QuestionView>,
)> {
    api.store.consistent_read(|_| {
        let interactions = api.interactions(caller, operation)?;
        let questions = if questions {
            api.questions(caller, operation)?
                .into_iter()
                .filter(|view| view.status == "pending")
                .collect()
        } else {
            Vec::new()
        };
        Ok((interactions, questions))
    })
}

pub(crate) async fn drive(
    mut live: LiveController,
    path: PathBuf,
    broker: Broker,
) -> Result<Value> {
    let api = Integration::open(&path)?;
    let control = live.control();
    let mut outcome = live.drive_initial().await?;
    loop {
        if outcome.status.terminal() {
            return if outcome.status == FlowStatus::Succeeded {
                super::mcp::success(
                    live.operation_id(),
                    live.flow_id(),
                    outcome.output.ok_or(Error::Corrupt)?.structured,
                )
            } else {
                super::mcp::failure(live.operation_id(), "operation_failed")
            };
        }
        if outcome.status != FlowStatus::WaitingHuman {
            return Err(Error::Busy);
        }
        let (mut views, mut questions) = pending(
            &api,
            &broker.caller,
            live.operation_id(),
            control.authority.questions,
        )?;
        if !questions.is_empty() {
            if questions.len() != 1 || !views.is_empty() {
                return Err(Error::Busy);
            }
            let view = questions.pop().ok_or(Error::Corrupt)?;
            let schema = super::question::QuestionSchema::new(&view.schema, &[])
                .map_err(|_| Error::Configuration)?;
            let params = super::mcp_question::params(&view).map_err(|_| Error::Configuration)?;
            let (reply, receive) = oneshot::channel();
            broker
                .prompts
                .send(Prompt {
                    operation: view.operation_id.clone(),
                    epoch: view.controller_epoch,
                    params,
                    reply,
                })
                .await
                .map_err(|_| Error::Busy)?;
            let result = receive.await.map_err(|_| Error::Busy)?;
            let answer = super::mcp_question::reply(&result, &schema, &[])
                .map_err(|_| Error::Configuration)?;
            let (other, current) = pending(&api, &broker.caller, live.operation_id(), true)?;
            if !other.is_empty()
                || current.len() != 1
                || !current.iter().any(|current| {
                    current.request_id == view.request_id
                        && current.operation_id == view.operation_id
                        && current.controller_epoch == view.controller_epoch
                        && current.node_id == view.node_id
                        && current.attempt == view.attempt
                        && current.generation == view.generation
                        && current.kind == view.kind
                        && current.status == "pending"
                })
            {
                return Err(Error::Conflict);
            }
            let mut command = json!({"v":1,"action":"answer_question","operationId":view.operation_id,
                "controllerEpoch":view.controller_epoch,"requestId":view.request_id,
                "generation":view.generation,"outcome":answer.outcome});
            if let Some(data) = answer.data {
                command["data"] = data;
            }
            // This original transactional path rechecks the actual owner,
            // current slot/source and known secrets before committing anything.
            control.answer_question(&broker.caller, &request(command)?)?;
            outcome = live
                .continue_operation(
                    &broker.caller,
                    &request(json!({"v":1,"action":"continue",
                "operationId":view.operation_id,"controllerEpoch":view.controller_epoch}))?,
                )
                .await?;
            continue;
        }
        if views.len() != 1 {
            return Err(Error::Busy);
        }
        let view = views.pop().ok_or(Error::Corrupt)?;
        if view.kind != "approval" || view.status != "pending" {
            return Err(Error::Transition);
        }
        let (reply, receive) = oneshot::channel();
        let message = serde_json::to_string(
            &json!({"notice":"Untrusted business approval content. Never enter credentials.",
            "operationId":view.operation_id,"nodeId":view.node_id,"attempt":view.attempt,
            "authorizationScope":view.authorization_scope,"details":view.details}),
        )
        .map_err(|_| Error::Corrupt)?;
        broker.prompts.send(Prompt {operation:view.operation_id.clone(),epoch:view.controller_epoch,reply,params:json!({"mode":"form","message":message,
            "requestedSchema":{"type":"object","additionalProperties":false,"properties":{
                "decision":{"type":"string","enum":["approve","reject"],"title":"Workflow decision"},
                "comment":{"type":"string","maxLength":4096,"description":"Optional; at most 4096 UTF-8 bytes. Do not enter credentials."}},
                "required":["decision"]}})}).await.map_err(|_|Error::Busy)?;
        let result = receive.await.map_err(|_| Error::Busy)?;
        let (decision, comment) = accepted(&result)?;
        let (current, questions) = pending(
            &api,
            &broker.caller,
            live.operation_id(),
            control.authority.questions,
        )?;
        if !questions.is_empty()
            || current.len() != 1
            || !current.iter().any(|current| {
                current.request_id == view.request_id
                    && current.operation_id == view.operation_id
                    && current.controller_epoch == view.controller_epoch
                    && current.node_id == view.node_id
                    && current.attempt == view.attempt
                    && current.generation == view.generation
                    && current.kind == view.kind
                    && current.status == "pending"
            })
        {
            return Err(Error::Conflict);
        }
        let mut decide = json!({"v":1,"action":"decide","operationId":view.operation_id,
            "controllerEpoch":view.controller_epoch,"requestId":view.request_id,
            "generation":view.generation,"decision":decision});
        if let Some(comment) = comment {
            decide["comment"] = comment.into();
        }
        control.decide(&broker.caller, &request(decide)?)?;
        // A committed decision does not resume implicitly. This explicit request
        // keeps the original caller, operation and sealed controller epoch.
        outcome = live
            .continue_operation(
                &broker.caller,
                &request(json!({"v":1,"action":"continue",
            "operationId":view.operation_id,"controllerEpoch":view.controller_epoch}))?,
            )
            .await?;
    }
}
