//! Exact controller history inside the caller's authenticated SQL snapshot.
//! Reading this history creates no execution or native-cleanup authority.
use super::{facade::ControllerPhase, request::MAX_EPOCH};
use crate::{
    Error, Result,
    event::Event,
    store::{self, sql},
};
use rusqlite::Connection;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    version: u64,
    operation_id: String,
    revision: String,
    principal_id: String,
    session_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stopped {
    version: u64,
    operation_id: String,
    controller_epoch: u64,
    reason: String,
    #[serde(
        rename = "_engine_audit_only",
        default,
        deserialize_with = "present_bool"
    )]
    audit_only: Option<bool>,
}
fn present_bool<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attached {
    version: u64,
    operation_id: String,
    previous_epoch: u64,
    controller_epoch: u64,
    principal_id: String,
    session_id: String,
    detached_event_id: String,
}
pub(crate) struct Current {
    pub epoch: u64,
    pub session: String,
    pub phase: ControllerPhase,
}
struct Replay<'a> {
    root: &'a str,
    operation: &'a str,
    principal: &'a str,
    creation_session: &'a str,
    revision: &'a str,
    current: Option<Current>,
    detached: Option<String>,
    terminal: bool,
}
fn payload<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T> {
    // Deserialize the original SQL JSON directly: Value would erase duplicate
    // object keys before the closed payload structs could reject them.
    serde_json::from_str(raw).map_err(|_| Error::Corrupt)
}
impl Replay<'_> {
    fn step(&mut self, event: &Event, raw: &str) -> Result<()> {
        if event.flow_instance_id != self.root {
            return Err(Error::Corrupt);
        }
        let control = matches!(
            event.kind.as_str(),
            "IntegrationOperationBound"
                | "IntegrationDriverQuiescing"
                | "IntegrationDriverDetached"
                | "IntegrationDriverAttached"
        );
        if !control {
            if event.kind.starts_with("IntegrationDriver") {
                return Err(Error::Corrupt);
            }
            if event.payload["_engine_audit_only"] != true
                && matches!(
                    event.kind.as_str(),
                    "CancelRequested" | "FlowFailed" | "FlowOutputsEvaluated" | "FlowOutputFailed"
                )
            {
                self.terminal = true;
            }
            return Ok(());
        }
        if event.node_instance_id.is_some() {
            return Err(Error::Corrupt);
        }
        if event.kind == "IntegrationOperationBound" {
            let bound: Bound = payload(raw)?;
            if self.current.is_some()
                || self.terminal
                || bound.version != 1
                || event.event_id != format!("{}:integration-bound", self.root)
                || bound.operation_id != self.operation
                || bound.principal_id != self.principal
                || bound.session_id != self.creation_session
                || bound.revision != self.revision
            {
                return Err(Error::Corrupt);
            }
            self.current = Some(Current {
                epoch: 1,
                session: bound.session_id,
                phase: ControllerPhase::Active,
            });
            return Ok(());
        }
        let current = self.current.as_mut().ok_or(Error::Corrupt)?;
        if event.kind == "IntegrationDriverAttached" {
            let attached: Attached = payload(raw)?;
            if self.terminal
                || current.phase != ControllerPhase::Detached
                || attached.version != 1
                || attached.operation_id != self.operation
                || attached.principal_id != self.principal
                || attached.session_id.is_empty()
                || attached.session_id.len() > 128
                || !attached
                    .session_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                || attached.previous_epoch != current.epoch
                || current.epoch >= MAX_EPOCH
                || attached.controller_epoch != current.epoch + 1
                || event.event_id
                    != format!(
                        "{}:controller-attached:{}",
                        self.root, attached.controller_epoch
                    )
                || self.detached.as_deref() != Some(attached.detached_event_id.as_str())
            {
                return Err(Error::Corrupt);
            }
            current.epoch = attached.controller_epoch;
            current.session = attached.session_id;
            current.phase = ControllerPhase::Active;
            self.detached = None;
            return Ok(());
        }
        let stopped: Stopped = payload(raw)?;
        if stopped.version != 1
            || stopped.operation_id != self.operation
            || stopped.controller_epoch != current.epoch
            || stopped.audit_only != self.terminal.then_some(true)
        {
            return Err(Error::Corrupt);
        }
        if event.kind == "IntegrationDriverQuiescing" {
            if current.phase != ControllerPhase::Active
                || stopped.reason != "detach_driver"
                || event.event_id != format!("{}:controller-quiescing:{}", self.root, current.epoch)
            {
                return Err(Error::Corrupt);
            }
            current.phase = ControllerPhase::Quiescing;
        } else {
            let legacy_terminal = self.terminal
                && stopped.reason == "terminal_shutdown"
                && matches!(
                    current.phase,
                    ControllerPhase::Active | ControllerPhase::Quiescing
                );
            let nonterminal = !self.terminal
                && stopped.reason == "detach_driver"
                && current.phase == ControllerPhase::Quiescing;
            if !(legacy_terminal || nonterminal)
                || event.event_id != format!("{}:controller-closed:{}", self.root, current.epoch)
            {
                return Err(Error::Corrupt);
            }
            current.phase = ControllerPhase::Detached;
            self.detached = Some(event.event_id.clone());
        }
        Ok(())
    }
}

/// The caller must authenticate the chain/admission in the same read or write
/// snapshot. Deliberately do not recursively invoke Agent journal verification.
pub(crate) fn read(connection: &Connection, operation: &str) -> Result<Current> {
    let (root, principal, creation_session, revision): (String,String,String,String) = sql(connection.query_row(
        "SELECT flow_id,principal_id,session_id,revision FROM integration_operations WHERE operation_id=?1", [operation],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
    let mut replay = Replay {
        root: &root,
        operation,
        principal: &principal,
        creation_session: &creation_session,
        revision: &revision,
        current: None,
        detached: None,
        terminal: false,
    };
    let events = store::events_for(connection, &root)?;
    if events.first().is_none_or(|e| e.kind != "Start") {
        return Err(Error::Corrupt);
    }
    let bound_index = 1 + usize::from(
        events
            .get(1)
            .is_some_and(|e| e.kind == "SecretBindingsFrozen"),
    );
    if events
        .get(bound_index)
        .is_none_or(|e| e.kind != "IntegrationOperationBound")
    {
        return Err(Error::Corrupt);
    }
    for event in events {
        let raw: String = if matches!(
            event.kind.as_str(),
            "IntegrationOperationBound"
                | "IntegrationDriverQuiescing"
                | "IntegrationDriverDetached"
                | "IntegrationDriverAttached"
        ) {
            sql(connection.query_row(
                "SELECT payload FROM event_log WHERE seq=?1",
                [event.seq],
                |r| r.get(0),
            ))?
        } else {
            String::new()
        };
        replay.step(&event, &raw)?;
    }
    let current = replay.current.ok_or(Error::Corrupt)?;
    let projected: (String,String,i64,String) = sql(connection.query_row(
        "SELECT principal_id,session_id,epoch,phase FROM integration_controllers WHERE operation_id=?1",[operation],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
    let phase: ControllerPhase = serde_json::from_value(serde_json::Value::String(projected.3))
        .map_err(|_| Error::Corrupt)?;
    let epoch = u64::try_from(projected.2).map_err(|_| Error::Corrupt)?;
    if projected.0 != principal
        || projected.1 != current.session
        || epoch != current.epoch
        || phase != current.phase
    {
        return Err(Error::Corrupt);
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_control_payload_refuses_duplicate_null_unknown_and_noninteger_epoch() {
        for raw in [
            r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver","version":1}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":null,"reason":"detach_driver"}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver","extra":true}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":1.0,"reason":"detach_driver"}"#,
            r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver","_engine_audit_only":null}"#,
        ] {
            assert!(payload::<Stopped>(raw).is_err());
        }
        assert!(
            payload::<Stopped>(
                r#"{"version":1,"operation_id":"o","controller_epoch":1,"reason":"detach_driver"}"#
            )
            .is_ok()
        );
    }
}
