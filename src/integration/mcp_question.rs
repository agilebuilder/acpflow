//! Non-secret question forms for the pinned MCP 2025-11-25 primitive subset.
//! Conversion grants no answer, continuation, callback or controller authority.
use super::{
    QuestionView,
    question::{QuestionError, QuestionSchema},
    request::QuestionOutcome,
};
use serde_json::{Map, Value, json};

type Result<T> = std::result::Result<T, QuestionError>;
const MAX_EXACT_NUMBER: f64 = 9_007_199_254_740_991.0;

pub(super) struct Answer {
    pub outcome: QuestionOutcome,
    pub data: Option<Value>,
}

fn exact_number(value: &Value) -> Result<()> {
    let number = value.as_f64().ok_or(QuestionError::Unsupported)?;
    if !number.is_finite() || number.abs() > MAX_EXACT_NUMBER {
        return Err(QuestionError::Unsupported);
    }
    Ok(())
}

fn field(value: &Value) -> Result<Value> {
    let source = value.as_object().ok_or(QuestionError::Unsupported)?;
    let mut target = source.clone();
    match value["type"].as_str() {
        Some("string") => {
            // The pinned StringSchema has no pattern. Never pretend that a
            // prose example authorizes dropping or forwarding this constraint.
            if source.contains_key("pattern") {
                return Err(QuestionError::Unsupported);
            }
            let choices = source.contains_key("enum") || source.contains_key("oneOf");
            if choices
                && ["minLength", "maxLength", "format"]
                    .iter()
                    .any(|key| source.contains_key(*key))
            {
                return Err(QuestionError::Unsupported);
            }
            for key in ["minLength", "maxLength"] {
                if let Some(value) = source.get(key) {
                    exact_number(value)?;
                }
            }
            if let Some(options) = source.get("oneOf") {
                let options = options.as_array().ok_or(QuestionError::Unsupported)?;
                if options
                    .iter()
                    .any(|option| option.get("description").is_some())
                {
                    return Err(QuestionError::Unsupported);
                }
                if options.iter().all(|option| option.get("title").is_none()) {
                    // Source validation already proves distinct string consts;
                    // oneOf and enum then express exactly the same membership.
                    target.remove("oneOf");
                    target.insert(
                        "enum".into(),
                        Value::Array(
                            options
                                .iter()
                                .map(|option| option["const"].clone())
                                .collect(),
                        ),
                    );
                } else {
                    target.insert("oneOf".into(), Value::Array(options.iter().map(|option| {
                        json!({"const":option["const"],"title":option.get("title").unwrap_or(&option["const"])})
                    }).collect()));
                }
            }
        }
        Some("number" | "integer") => {
            for key in ["minimum", "maximum", "default"] {
                if let Some(value) = source.get(key) {
                    exact_number(value)?;
                }
            }
        }
        Some("boolean") => {}
        _ => return Err(QuestionError::Unsupported),
    }
    Ok(Value::Object(target))
}

pub(super) fn schema(source: &QuestionSchema) -> Result<Value> {
    let raw = source.raw();
    let properties = raw["properties"]
        .as_object()
        .ok_or(QuestionError::Unsupported)?;
    let mut fields = Map::new();
    for (name, value) in properties {
        fields.insert(name.clone(), field(value)?);
    }
    let mut target = json!({"type":"object","properties":fields});
    if let Some(required) = raw.get("required") {
        target["required"] = required.clone();
    }
    // Root title/description are not in MCP's requestedSchema type. params()
    // carries them explicitly as untrusted plain message metadata instead.
    Ok(target)
}

pub(super) fn params(view: &QuestionView) -> Result<Value> {
    if view.v != 1
        || view.kind != "question"
        || view.status != "pending"
        || view.content_notice != "untrusted_business_content"
    {
        return Err(QuestionError::Invalid);
    }
    let source = QuestionSchema::new(&view.schema, &[])?;
    let requested = schema(&source)?;
    let mut annotations = Map::new();
    for key in ["title", "description"] {
        if let Some(value) = source.raw().get(key) {
            annotations.insert(key.into(), value.clone());
        }
    }
    let message = serde_json::to_string(&json!({
        "notice":"Untrusted business question content. Never enter credentials.",
        "operationId":view.operation_id,"controllerEpoch":view.controller_epoch,
        "requestId":view.request_id,"nodeId":view.node_id,"attempt":view.attempt,
        "generation":view.generation,"kind":view.kind,
        "authorizationScope":view.authorization_scope,"message":view.message,
        "schemaAnnotations":annotations
    }))
    .map_err(|_| QuestionError::Invalid)?;
    Ok(json!({"mode":"form","message":message,"requestedSchema":requested}))
}

pub(super) fn reply(result: &Value, source: &QuestionSchema, known: &[String]) -> Result<Answer> {
    let object = result.as_object().ok_or(QuestionError::Invalid)?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "action" | "content" | "_meta"))
        || object.get("_meta").is_some_and(|value| !value.is_object())
    {
        return Err(QuestionError::Invalid);
    }
    let outcome = match result["action"].as_str() {
        Some("accept") => QuestionOutcome::Accept,
        Some("decline") => QuestionOutcome::Decline,
        Some("cancel") => QuestionOutcome::Cancel,
        _ => return Err(QuestionError::Invalid),
    };
    let data = if outcome == QuestionOutcome::Accept {
        let data = object.get("content").ok_or(QuestionError::Invalid)?;
        source.validate_answer(data, known)?;
        for value in data.as_object().ok_or(QuestionError::Invalid)?.values() {
            if value.is_number() {
                exact_number(value)?;
            }
        }
        Some(data.clone())
    } else {
        // An RPC error, EOF, dropped reply or malformed result is never a
        // manufactured user choice; decline/cancel cannot carry business data.
        if object.contains_key("content") {
            return Err(QuestionError::Invalid);
        }
        None
    };
    Ok(Answer { outcome, data })
}

#[cfg(all(test, feature = "test-hooks"))]
#[path = "../../tests/support/m3_mcp_question_independent.rs"]
mod independent;
