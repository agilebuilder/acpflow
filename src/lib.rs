//! Durable session-level ACP workflows, deterministic contracts and audit state.
pub mod acp;
pub mod approval;
pub mod code;
pub mod definition;
pub mod engine;
pub mod envelope;
pub mod event;
pub mod fan_out;
pub mod gate;
pub mod loop_region;
pub mod metering;
pub mod outbox;
pub mod permission;
pub mod progress;
mod projection;
pub mod recovery;
pub mod schema;
pub mod state;
pub mod store;
pub mod template;
pub mod workspace;

use thiserror::Error;

/// Errors describe structure and locations, never prompt values or schema instances.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid definition: {0}")]
    Definition(String),
    #[error("invalid template or missing reference")]
    Template,
    #[error("invalid gate expression at token {0}")]
    Expression(usize),
    #[error("structured extraction failed and gate has no fallback_edge")]
    MissingFallback,
    #[error("missing completed node output")]
    MissingOutput,
    #[error("invalid or unavailable local draft-07 schema")]
    Schema,
    #[error("value does not satisfy input schema")]
    InputSchema,
    #[error("protocol workspace request denied")]
    Workspace,
    #[error("configuration file cannot be read")]
    Configuration,
    #[error("persistent storage is unavailable")]
    Storage,
    #[error("persistent state or event chain is corrupt")]
    Corrupt,
    #[error("event id or instance conflicts with existing data")]
    Conflict,
    #[error("invalid state transition")]
    Transition,
    #[error("flow is already being driven")]
    Busy,
    #[error("ACP agent connection failed")]
    Agent,
    #[error("ACP session is unavailable for resume")]
    SessionUnavailable,
    #[error("ACP operation cancelled")]
    AgentCancelled,
    #[error("ACP operation timed out")]
    AgentTimeout,
    #[error("node is waiting for a human decision")]
    AwaitingHuman,
    #[error("permission was rejected")]
    PermissionDenied,
    #[error("code execution failed: {0:?}")]
    Code(crate::code::CodeError),
}
impl From<crate::code::CodeError> for Error {
    fn from(error: crate::code::CodeError) -> Self {
        Self::Code(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
