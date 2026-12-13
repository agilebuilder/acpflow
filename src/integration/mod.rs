//! Shared integration boundary. No request body creates caller authority.
//!
//! Request types alone do not enable dispatch, migration or controller recovery.
pub mod acp;
mod acp_native;
pub(crate) mod admission;
pub(crate) mod birth;
pub mod bootstrap;
pub(crate) mod cleanup;
pub mod control;
pub(crate) mod controller_history;
pub mod conversation;
pub mod facade;
#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod family_question;
pub(crate) mod family_setup;
#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod family_snapshot;
#[cfg(target_os = "linux")]
mod family_unadmitted;
// Data codec first; the distinct original-owner Q/D issuer and relational
// history verifier are still required before this origin can be enabled.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "unadmitted family writer and history reader pending"
    )
)]
mod family_unadmitted_record;
pub(crate) mod guard;
pub(crate) mod guard2;
pub(crate) mod inner_question;
pub mod interaction;
#[cfg(all(test, target_os = "linux"))]
mod linux_cold_qualification;
pub mod live;
pub mod mcp;
mod mcp_form;
mod mcp_json;
mod mcp_observation;
mod mcp_question;
mod mcp_schema;
pub mod mcp_stdio;
#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod mixed_worker;
pub mod native;
#[cfg(any(windows, target_os = "linux"))]
mod native_actor;
#[cfg(any(windows, target_os = "linux"))]
mod native_recovery;
#[cfg(any(windows, target_os = "linux"))]
pub use native_actor::NativeController;
#[cfg(any(windows, target_os = "linux"))]
pub use native_recovery::{NativeAttachmentState, NativeCleanupState, NativeRecovery};
pub(crate) mod plain_code_host_file;
pub(crate) mod plain_history;
pub(crate) mod plain_host_file;
#[cfg(target_os = "linux")]
pub mod plain_local;
pub mod plain_metadata;
pub mod profile;
pub mod question;
pub mod question_record;
pub(crate) mod question_storage;
#[cfg(target_os = "linux")]
mod unconfirmed_start;
pub use question_storage::StoredQuestion;
pub use question_storage::{QuestionReceipt, QuestionView};
pub mod replay;
pub mod request;
pub mod sidecar;
pub(crate) mod storage;
pub mod upgrade;
mod upgrade_schema;
pub mod wire;

#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod marked_owner;
