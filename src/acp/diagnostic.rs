//! Finite observations only: SDK error bodies never enter this representation.
use super::{EventSink, callback_scope::Scope, session::Capture};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    InitializeReady,
    NewSession,
    ResumeSession,
    Prompt,
    ConnectionOwner,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Category {
    IncomingTransportClosed,
    LocalConnectionTerminated,
    RpcOrSdkError,
    LocalReadyTimeout,
    LocalReadyClosed,
    ConnectionCompletedOk,
    OwnedWaitOk,
    OwnedWaitError,
    LocalStop,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CodeState {
    Known,
    Other,
    Unavailable,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Trigger {
    ConnectionCompleted,
    OwnedWaitCompleted,
    StopSignalled,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WaitResult {
    Ok,
    Error,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Diagnostic {
    schema_version: u8,
    connection_id: String,
    phase: Phase,
    category: Category,
    rpc_code: Option<i32>,
    rpc_code_state: CodeState,
    termination_trigger: Option<Trigger>,
    owned_wait_result: Option<WaitResult>,
    // The current held waits expose Result<()>; never manufacture exit 0.
    native_exit_code: Option<i32>,
}

/// Restore only a validated finite machine DTO at its exact event path.
/// This is never applied to Agent session_update or arbitrary nested metadata.
pub(crate) fn control_payload(value: &Value) -> Option<Value> {
    // Option<T> deserialization accepts an absent field. Machine metadata must
    // instead carry the full exact schema, including explicit unavailable nulls.
    if value.as_object()?.len() != 9 {
        return None;
    }
    let diagnostic: Diagnostic = serde_json::from_value(value.clone()).ok()?;
    if diagnostic.schema_version != 1
        || diagnostic.native_exit_code.is_some()
        || uuid::Uuid::parse_str(&diagnostic.connection_id)
            .ok()?
            .to_string()
            != diagnostic.connection_id
        || !matches!(
            (diagnostic.rpc_code_state, diagnostic.rpc_code),
            (
                CodeState::Known,
                Some(-32700 | -32600 | -32601 | -32602 | -32603 | -32800 | -32000 | -32002)
            ) | (CodeState::Other | CodeState::Unavailable, None)
        )
    {
        return None;
    }
    diagnostic.payload().ok()
}

impl Diagnostic {
    pub(super) fn local(id: &uuid::Uuid, phase: Phase, category: Category) -> Self {
        Self {
            schema_version: 1,
            connection_id: id.to_string(),
            phase,
            category,
            rpc_code: None,
            rpc_code_state: CodeState::Unavailable,
            termination_trigger: None,
            owned_wait_result: None,
            native_exit_code: None,
        }
    }

    pub(super) fn rpc(id: &uuid::Uuid, phase: Phase, error: &agent_client_protocol::Error) -> Self {
        let category = if agent_client_protocol::is_incoming_transport_closed(error) {
            Category::IncomingTransportClosed
        } else if agent_client_protocol::is_connection_terminated(error) {
            Category::LocalConnectionTerminated
        } else {
            Category::RpcOrSdkError
        };
        let mut diagnostic = Self::local(id, phase, category);
        let code = error.code.value();
        if matches!(
            code,
            -32700 | -32600 | -32601 | -32602 | -32603 | -32800 | -32000 | -32002
        ) {
            diagnostic.rpc_code = Some(code);
            diagnostic.rpc_code_state = CodeState::Known;
        } else {
            diagnostic.rpc_code_state = CodeState::Other;
        }
        diagnostic
    }

    pub(super) fn connection(
        id: &uuid::Uuid,
        initialized: bool,
        result: std::result::Result<(), agent_client_protocol::Error>,
    ) -> Self {
        let phase = if initialized {
            Phase::ConnectionOwner
        } else {
            Phase::InitializeReady
        };
        let mut diagnostic = match result {
            Ok(()) => Self::local(id, phase, Category::ConnectionCompletedOk),
            Err(error) => Self::rpc(id, phase, &error),
        };
        diagnostic.termination_trigger = Some(Trigger::ConnectionCompleted);
        diagnostic
    }

    pub(super) fn wait(id: &uuid::Uuid, result: &Result<()>) -> Self {
        let mut diagnostic = Self::local(
            id,
            Phase::ConnectionOwner,
            if result.is_ok() {
                Category::OwnedWaitOk
            } else {
                Category::OwnedWaitError
            },
        );
        diagnostic.termination_trigger = Some(Trigger::OwnedWaitCompleted);
        diagnostic.owned_wait_result = Some(if result.is_ok() {
            WaitResult::Ok
        } else {
            WaitResult::Error
        });
        diagnostic
    }

    pub(super) fn stop(id: &uuid::Uuid) -> Self {
        let mut diagnostic = Self::local(id, Phase::ConnectionOwner, Category::LocalStop);
        diagnostic.termination_trigger = Some(Trigger::StopSignalled);
        diagnostic
    }

    pub(super) fn payload(&self) -> Result<Value> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Storage)?;
        if bytes.len() > 1024 {
            return Err(Error::Storage);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::Storage)
    }
}

enum Delivery {
    Delivered,
    SuppressedScopeClosed,
}

fn deliver(
    scope: Option<&Arc<Scope>>,
    sink: &EventSink,
    diagnostic: &Diagnostic,
) -> Result<Delivery> {
    let _lease = match scope.map(|scope| scope.enter()).transpose() {
        Ok(lease) => lease,
        Err(Error::AgentCancelled) => return Ok(Delivery::SuppressedScopeClosed),
        Err(error) => return Err(error),
    };
    // A sink's own AgentCancelled is an error, not a gate rejection.
    sink("agent_connection_diagnostic", diagnostic.payload()?)?;
    Ok(Delivery::Delivered)
}

/// Callback failure wins at the final take; no Capture lock crosses a sink.
pub(super) fn resolve(
    capture: &Mutex<Capture>,
    scope: Option<&Arc<Scope>>,
    sink: &EventSink,
    diagnostic: Option<&Diagnostic>,
) -> Result<()> {
    let prior = capture.lock().unwrap().failure.take();
    if let Some(error) = prior {
        return Err(error);
    }
    let delivered = diagnostic
        .map(|diagnostic| deliver(scope, sink, diagnostic))
        .transpose();
    let concurrent = capture.lock().unwrap().failure.take();
    if let Some(error) = concurrent {
        return Err(error);
    }
    delivered.map(|_| ())
}

#[cfg(test)]
#[path = "diagnostic_independent_tests.rs"]
mod independent_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn untrusted_error_body_never_changes_the_finite_descriptor() {
        let id = uuid::Uuid::new_v4();
        let first: agent_client_protocol::Error = serde_json::from_value(json!({
            "code":-32603,"message":"private-canary-one",
            "data":{"reason":"incoming_transport_closed","password":"canary-one"}
        }))
        .unwrap();
        let second: agent_client_protocol::Error = serde_json::from_value(json!({
            "code":-32603,"message":"different-private-canary",
            "data":{"reason":"connection_terminated","password":"canary-two"}
        }))
        .unwrap();
        let a = Diagnostic::rpc(&id, Phase::Prompt, &first)
            .payload()
            .unwrap();
        let b = Diagnostic::rpc(&id, Phase::Prompt, &second)
            .payload()
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(a["category"], "rpc_or_sdk_error");
        assert!(!a.to_string().contains("canary"));
        assert_eq!(control_payload(&a).unwrap(), a);
        let mut malformed = a.clone();
        malformed["rpc_code"] = json!(42);
        assert!(control_payload(&malformed).is_none());
        malformed = a;
        malformed["business"] = json!("private-canary");
        assert!(control_payload(&malformed).is_none());
    }

    #[test]
    fn existing_unit_wait_result_is_never_a_native_exit_code() {
        let id = uuid::Uuid::new_v4();
        for result in [Ok(()), Err(Error::Agent)] {
            let value = Diagnostic::wait(&id, &result).payload().unwrap();
            assert_eq!(value["termination_trigger"], "owned_wait_completed");
            assert_eq!(value["native_exit_code"], Value::Null);
            assert_eq!(
                value["owned_wait_result"],
                if result.is_ok() { "ok" } else { "error" }
            );
            assert!(serde_json::to_vec(&value).unwrap().len() <= 1024);
        }
    }
}
