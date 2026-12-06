//! Durable session-level ACP workflows, deterministic contracts and audit state.
pub mod acp;
pub mod agent_process;
pub mod approval;
pub mod code;
pub mod definition;
pub mod engine;
pub mod envelope;
pub mod event;
pub mod failure;
pub mod fan_out;
pub mod gate;
#[cfg(feature = "integration")]
pub mod integration;
pub mod loop_region;
pub mod metering;
pub mod outbox;
pub mod outputs;
pub mod permission;
pub mod progress;
mod projection;
pub mod recovery;
pub mod schema;
pub mod state;
pub mod store;
pub mod template;
pub mod vault;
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
    #[error(
        "secret input requires an interactive terminal and must fit the input limit; input may have been cancelled"
    )]
    SecretInput,
    #[error("secret vault could not be unlocked")]
    SecretUnlock,
    #[error("protocol workspace request denied")]
    Workspace,
    #[error("configuration file cannot be read")]
    Configuration,
    #[cfg(feature = "integration")]
    #[error("canonical integration output exceeds its byte limit")]
    IntegrationOutputTooLarge,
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
    /// Fixed machine classification only; never a guest body or business error.
    #[error("agent guest control failed: {0:?}")]
    GuestControl(crate::agent_process::macos_wire::FailureCode),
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

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod mac_flat_roles_tests;

// Producer qualification for the currently admitted Windows/Linux grammar.
// Shared nested-metadata decoding has host-independent unit tests separately.
#[cfg(all(test, feature = "integration", any(windows, target_os = "linux")))]
#[path = "../tests/support/m3_plain_bindings_independent.rs"]
mod m3_plain_bindings_independent;
