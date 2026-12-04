//! Strict transport-independent commands for the integration v1 contract.
//!
//! Use `Request::parse` on bounded transport bytes before allocating a business
//! operation. Caller authentication is deliberately absent from these DTOs.
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value;
use std::fmt;

pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_COMMENT_BYTES: usize = 4096;
pub const MAX_QUESTION_BYTES: usize = 4096;
pub const MAX_EPOCH: u64 = (1_u64 << 53) - 1;

/// A fixed classification. Never include parser text or an untrusted field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("integration request exceeds its byte limit")]
    BodyTooLarge,
    #[error("invalid integration request")]
    InvalidRequest,
}

/// The typed payload is not caller authority. Validate through `Request` before
/// use; constructing or deserializing a Command alone is not admission.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
pub enum Command {
    #[serde(rename = "start")]
    Start {
        v: u8,
        workflow: String,
        revision: String,
        input: Value,
        #[serde(rename = "idempotencyKey")]
        idempotency_key: String,
    },
    #[serde(rename = "attach")]
    Attach {
        v: u8,
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "controllerEpoch")]
        controller_epoch: u64,
    },
    #[serde(rename = "continue")]
    Continue {
        v: u8,
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "controllerEpoch")]
        controller_epoch: u64,
    },
    #[serde(rename = "cancel")]
    Cancel {
        v: u8,
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "controllerEpoch")]
        controller_epoch: u64,
    },
    #[serde(rename = "detach")]
    Detach {
        v: u8,
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "controllerEpoch")]
        controller_epoch: u64,
    },
    #[serde(rename = "decide")]
    Decide {
        v: u8,
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "controllerEpoch")]
        controller_epoch: u64,
        #[serde(rename = "requestId")]
        request_id: String,
        generation: u32,
        decision: Decision,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        comment: Option<String>,
    },
    #[serde(rename = "answer_question")]
    AnswerQuestion {
        v: u8,
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "controllerEpoch")]
        controller_epoch: u64,
        #[serde(rename = "requestId")]
        request_id: String,
        generation: u32,
        outcome: QuestionOutcome,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        data: Option<Value>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Reject,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionOutcome {
    Accept,
    Decline,
    Cancel,
}

/// A validated immutable request. Debug intentionally omits all business data.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct Request(Command);
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Request([untrusted content omitted])")
    }
}
impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Command([untrusted content omitted])")
    }
}
impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let command = Command::deserialize(deserializer)
            .map_err(|_| D::Error::custom("invalid integration request"))?;
        Self::try_from(command).map_err(|_| D::Error::custom("invalid integration request"))
    }
}
impl Request {
    pub fn parse(bytes: &[u8]) -> Result<Self, RequestError> {
        if bytes.len() > MAX_BODY_BYTES {
            return Err(RequestError::BodyTooLarge);
        }
        serde_json::from_slice(bytes).map_err(|_| RequestError::InvalidRequest)
    }
    pub fn command(&self) -> &Command {
        &self.0
    }
}
impl TryFrom<Command> for Request {
    type Error = RequestError;
    fn try_from(command: Command) -> Result<Self, Self::Error> {
        // Also bound local typed construction and Deserialize entry points.
        let encoded = serde_json::to_vec(&command).map_err(|_| RequestError::InvalidRequest)?;
        if encoded.len() > MAX_BODY_BYTES {
            return Err(RequestError::BodyTooLarge);
        }
        if !command.valid() {
            return Err(RequestError::InvalidRequest);
        }
        Ok(Self(command))
    }
}
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
fn lower_hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn operation(value: &str) -> bool {
    value
        .strip_prefix("op_")
        .is_some_and(|id| lower_hex(id, 32))
}
fn epoch(value: u64) -> bool {
    (1..=MAX_EPOCH).contains(&value)
}
fn request_id(value: &str) -> bool {
    (1..=160).contains(&value.chars().count())
}
fn question_data(value: &Value) -> bool {
    let Some(fields) = value.as_object() else {
        return false;
    };
    fields.len() <= 16
        && fields.values().all(|v| match v {
            Value::String(s) => s.len() <= 1024,
            Value::Bool(_) | Value::Number(_) => true,
            _ => false,
        })
        && serde_json::to_vec(value).is_ok_and(|v| v.len() <= MAX_QUESTION_BYTES)
}
impl Command {
    fn valid(&self) -> bool {
        match self {
            Self::Start {
                v,
                workflow,
                revision,
                idempotency_key,
                ..
            } => {
                *v == 1
                    && (1..=128).contains(&workflow.len())
                    && workflow
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphanumeric())
                    && workflow
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && lower_hex(revision, 64)
                    && (1..=128).contains(&idempotency_key.len())
                    && idempotency_key.bytes().all(|b| b.is_ascii_graphic())
            }
            Self::Attach {
                v,
                operation_id,
                controller_epoch,
            }
            | Self::Continue {
                v,
                operation_id,
                controller_epoch,
            }
            | Self::Cancel {
                v,
                operation_id,
                controller_epoch,
            }
            | Self::Detach {
                v,
                operation_id,
                controller_epoch,
            } => *v == 1 && operation(operation_id) && epoch(*controller_epoch),
            Self::Decide {
                v,
                operation_id,
                controller_epoch,
                request_id: id,
                generation,
                comment,
                ..
            } => {
                *v == 1
                    && operation(operation_id)
                    && epoch(*controller_epoch)
                    && request_id(id)
                    && *generation > 0
                    && comment
                        .as_ref()
                        .is_none_or(|s| s.len() <= MAX_COMMENT_BYTES)
            }
            Self::AnswerQuestion {
                v,
                operation_id,
                controller_epoch,
                request_id: id,
                generation,
                outcome,
                data,
            } => {
                *v == 1
                    && operation(operation_id)
                    && epoch(*controller_epoch)
                    && request_id(id)
                    && *generation > 0
                    && match (outcome, data) {
                        (QuestionOutcome::Accept, Some(value)) => question_data(value),
                        (QuestionOutcome::Decline | QuestionOutcome::Cancel, None) => true,
                        _ => false,
                    }
            }
        }
    }
}
